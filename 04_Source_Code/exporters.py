"""Actionable SOC Exporters & Compiler Gates (`yara-x`, `pySigma`, Case Pack `.zip`, Charts).

Reuses:
- `yara_x.compile` (VirusTotal YARA-X compiler gate)
- `pysigma` (`SigmaRule.from_yaml`), `pysigma-backend-splunk` (`SplunkBackend`),
  and `pysigma-backend-elasticsearch` (`LuceneBackend`)
- `networkx` + `pyvis` (offline `cdn_resources="in_line"` graphs)
- `matplotlib` (`Agg` backend) for publication charts
"""

from __future__ import annotations

import io
import json
import re
import uuid
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import networkx as nx
import yaml
import yara_x
from pyvis.network import Network
from sigma.backends.elasticsearch import LuceneBackend
from sigma.backends.splunk import SplunkBackend
from sigma.rule import SigmaRule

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
        comment = f"{t.get('justification', '')}\nEvidence [{t.get('start_char')}:{t.get('end_char')}]: {snippet}"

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
        "name": f"CTI-Verify v4.0 — {doc_id}",
        "versions": {"attack": "16", "navigator": "4.5", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": (
            f"Verified MITRE ATT&CK Enterprise techniques extracted from {doc_id} "
            f"by CTI-Verify v4.0. Verified={len(verified_ttps)}, Review={len(flagged_ttps or [])}."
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
            {"name": "tool", "value": "CTI-Verify v4.0"},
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


def compile_sigma_to_siem(
    yaml_text: str,
    doc_id: str,
    siem_output_dir: Optional[str | Path] = None,
) -> Dict[str, Any]:
    """Validate Sigma YAML via `pySigma` and compile to Splunk SPL + Elasticsearch Lucene."""
    try:
        rule = SigmaRule.from_yaml(yaml_text)
        splunk_queries = SplunkBackend().convert_rule(rule)
        lucene_queries = LuceneBackend().convert_rule(rule)
        spl_str = "\n".join(splunk_queries) if splunk_queries else ""
        luc_str = "\n".join(lucene_queries) if lucene_queries else ""
        result: Dict[str, Any] = {
            "doc_id": doc_id,
            "sigma_compiled": True,
            "errors": [],
            "splunk_spl": spl_str,
            "elastic_lucene": luc_str,
        }
    except Exception as exc:
        result = {
            "doc_id": doc_id,
            "sigma_compiled": False,
            "errors": [str(exc)],
            "splunk_spl": "",
            "elastic_lucene": "",
        }

    if siem_output_dir is not None:
        sdir = Path(siem_output_dir)
        sdir.mkdir(parents=True, exist_ok=True)
        (sdir / f"{doc_id}_queries.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
        (sdir / f"{doc_id}.spl").write_text(result["splunk_spl"] + "\n", encoding="utf-8")
        (sdir / f"{doc_id}.lucene").write_text(result["elastic_lucene"] + "\n", encoding="utf-8")

    return result


def export_sigma_rule(
    doc_id: str,
    verified_iocs: List[Dict[str, Any]],
    verified_ttps: List[Any],
    output_path: Optional[str | Path] = None,
    siem_output_dir: Optional[str | Path] = None,
    return_compile_info: bool = False,
) -> Any:
    """Generate Sigma YAML, validate with PyYAML + pySigma, and compile to Splunk & Elastic."""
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
        tag = f"attack.{str(t['attack_id']).lower()}"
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
            f"Auto-generated Sigma rule from CTI-Verify v4.0 covering {len(verified_iocs)} "
            f"verified IoCs and {len(verified_ttps)} ATT&CK techniques from {doc_id}."
        ),
        "author": "CTI-Verify v4.0 (IDB30102 Group O)",
        "date": datetime.now(timezone.utc).strftime("%Y/%m/%d"),
        "tags": tags[:40],
        "logsource": {"category": "network_connection", "product": "windows"},
        "detection": detection,
        "falsepositives": [
            "Shared VPN/cloud/CDN infrastructure annotated by CIRCL MISP Warninglists",
            "Dual-use RMM tools recovered via LOLRMM context check",
        ],
        "level": "high",
    }

    yaml_text = yaml.safe_dump(sigma_doc, sort_keys=False, allow_unicode=True)
    validated = yaml.safe_load(yaml_text)
    if not isinstance(validated, dict) or "detection" not in validated:
        raise ValueError("Generated Sigma YAML failed PyYAML validation.")

    compile_info = compile_sigma_to_siem(yaml_text, doc_id, siem_output_dir=siem_output_dir)

    if output_path is not None:
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(yaml_text, encoding="utf-8")

    return (yaml_text, compile_info) if return_compile_info else yaml_text


def export_yara_rule(
    doc_id: str,
    verified_iocs: List[Dict[str, Any]],
    verified_ttps: List[Any],
    output_path: Optional[str | Path] = None,
    return_compile_info: bool = False,
) -> Any:
    """Generate YARA rule and validate with VirusTotal's `yara_x.compile` compiler gate."""
    safe_id = re.sub(r"[^A-Za-z0-9_]", "_", doc_id).strip("_") or "advisory"
    if safe_id[0].isdigit():
        safe_id = f"doc_{safe_id}"
    rule_name = f"CTI_Verify_{safe_id}"

    ttp_ids = sorted(
        {str((t.to_dict() if hasattr(t, "to_dict") else t)["attack_id"]) for t in verified_ttps}
    )
    attack_meta = ", ".join(ttp_ids[:25]).replace('"', "")

    string_lines: List[str] = []
    idx = 1
    seen_vals = set()
    for ioc in verified_iocs:
        itype = str(ioc["ioc_type"])
        if itype not in {"ipv4", "domain", "url", "md5", "sha1", "sha256"}:
            continue
        val = str(ioc["value"]).replace("\r", "").replace("\n", "")
        if val in seen_vals or not val:
            continue
        seen_vals.add(val)
        esc = val.replace("\\", "\\\\").replace('"', '\\"')
        string_lines.append(f'        ${itype}_{idx} = "{esc}" ascii wide nocase')
        idx += 1

    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    meta_block = [
        f'        description = "Verified indicators extracted from {safe_id} by CTI-Verify v4.0"',
        '        author = "CTI-Verify v4.0 (IDB30102 Group O)"',
        f'        date = "{today}"',
        f'        source_advisory = "{safe_id}"',
        f'        mitre_attack = "{attack_meta}"',
        '        status = "preliminary_proof_of_concept"',
    ]

    if string_lines:
        body = (
            f"rule {rule_name}\n{{\n    meta:\n"
            + "\n".join(meta_block)
            + "\n    strings:\n"
            + "\n".join(string_lines)
            + "\n    condition:\n        any of them\n}\n"
        )
    else:
        body = (
            f"rule {rule_name}\n{{\n    meta:\n"
            + "\n".join(meta_block)
            + "\n    condition:\n        false\n}\n"
        )

    # Mandatory YARA-X compiler gate
    try:
        yara_x.compile(body)
        compile_info: Dict[str, Any] = {"yara_x_compiled": True, "errors": []}
    except Exception as exc:
        compile_info = {"yara_x_compiled": False, "errors": [str(exc)]}

    if output_path is not None:
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(body, encoding="utf-8")

    return (body, compile_info) if return_compile_info else body


def _misp_attr_type(ioc_type: str) -> Tuple[str, str, bool]:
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
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    attributes: List[Dict[str, Any]] = []
    for ioc in verified_iocs:
        cat, mtype, to_ids = _misp_attr_type(str(ioc["ioc_type"]))
        verdict = str(ioc.get("verdict", "retained"))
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

    tags: List[Dict[str, str]] = [{"name": "tlp:clear"}, {"name": "source:cti-verify-v4"}]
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
            "info": f"CTI-Verify v4.0 — {doc_id} (Filtered {len(excluded_iocs or [])} benign IoCs)",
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


def export_case_pack_zip(
    doc_id: str,
    stix_bundle_dict: Dict[str, Any],
    navigator_layer: Dict[str, Any],
    sigma_yaml: str,
    siem_compile_info: Dict[str, Any],
    yara_text: str,
    misp_event: Dict[str, Any],
    html_report: str,
    graph_html: str,
    audit_csv_text: str,
    output_path: Optional[str | Path] = None,
) -> bytes:
    """Bundle all validated SOC artifacts into a single 1-click Incident Case Pack `.zip`."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(f"{doc_id}_stix21.json", json.dumps(stix_bundle_dict, indent=2))
        zf.writestr(f"{doc_id}_navigator.json", json.dumps(navigator_layer, indent=2))
        zf.writestr(f"{doc_id}_sigma.yml", sigma_yaml)
        zf.writestr(f"siem_queries/{doc_id}_queries.json", json.dumps(siem_compile_info, indent=2))
        zf.writestr(f"siem_queries/{doc_id}.spl", siem_compile_info.get("splunk_spl", "") + "\n")
        zf.writestr(f"siem_queries/{doc_id}.lucene", siem_compile_info.get("elastic_lucene", "") + "\n")
        zf.writestr(f"{doc_id}.yar", yara_text)
        zf.writestr(f"{doc_id}_misp.json", json.dumps(misp_event, indent=2))
        zf.writestr(f"{doc_id}_report.html", html_report)
        zf.writestr(f"{doc_id}_graph.html", graph_html)
        zf.writestr(f"{doc_id}_audit.csv", audit_csv_text)
    zip_bytes = buf.getvalue()
    if output_path is not None:
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(zip_bytes)
    return zip_bytes


def build_stix_graph(
    doc_id: str,
    verified_iocs: List[Dict[str, Any]],
    verified_ttps: List[Any],
) -> nx.DiGraph:
    g = nx.DiGraph()
    report_node = f"report::{doc_id}"
    g.add_node(
        report_node,
        label=doc_id,
        node_type="report",
        color="#14B8A6",
        size=30,
        shape="box",
        title=f"Report: {doc_id}\nVerified IoCs: {len(verified_iocs)}\nVerified TTPs: {len(verified_ttps)}",
    )
    ioc_nodes: List[str] = []
    for ioc in verified_iocs:
        val = str(ioc["value"])
        itype = str(ioc["ioc_type"])
        verdict = str(ioc.get("verdict", "retained"))
        nid = f"ioc::{itype}::{val}"
        short_label = val if len(val) <= 24 else f"{val[:11]}...{val[-8:]}"
        if verdict == "retained_flagged_dual_use_rmm":
            color, ntype = "#f59e0b", "ioc_rmm"
        elif verdict == "retained_flagged_cdn_payload":
            color, ntype = "#ec4899", "ioc_cdn"
        elif verdict == "retained_flagged_ddns":
            color, ntype = "#f97316", "ioc_ddns"
        elif verdict == "retained_flagged_shared_infra":
            color, ntype = "#818cf8", "ioc_shared"
        else:
            color, ntype = "#38bdf8", "ioc"
        wl_note = f"\nAnnotation: {ioc.get('warninglist_name')}" if ioc.get("warninglist_name") else ""
        g.add_node(
            nid,
            label=f"[{itype.upper()}] {short_label}",
            node_type=ntype,
            color=color,
            size=15,
            shape="dot",
            title=f"{itype.upper()}: {val}\nVerdict: {verdict}\nConf: {float(ioc.get('confidence', 1.0)):.2f}\nSpan: [{ioc.get('start_char')}:{ioc.get('end_char')}]{wl_note}",
        )
        g.add_edge(report_node, nid, title="references", color="#475569")
        ioc_nodes.append(nid)

    ttp_nodes: List[str] = []
    seen_tactics = set()
    for raw_ttp in verified_ttps:
        t = raw_ttp.to_dict() if hasattr(raw_ttp, "to_dict") else dict(raw_ttp)
        aid = str(t["attack_id"])
        name = str(t.get("name", aid))
        nid = f"ttp::{aid}"
        short_name = name if len(name) <= 24 else f"{name[:21]}..."
        g.add_node(
            nid,
            label=f"{aid}\n{short_name}",
            node_type="ttp",
            color="#2dd4bf",
            size=20,
            shape="diamond",
            title=f"{aid} — {name}\nTactic: {t.get('tactic')}\nConf: {float(t.get('confidence', 0)):.2f}\n{t.get('justification', '')}",
        )
        g.add_edge(report_node, nid, title="evidences", color="#14b8a6")
        ttp_nodes.append(nid)
        for tac in [x.strip() for x in str(t.get("tactic", "Enterprise")).split(",") if x.strip()]:
            tnid = f"tactic::{tac}"
            if tnid not in seen_tactics:
                seen_tactics.add(tnid)
                g.add_node(tnid, label=tac, node_type="tactic", color="#a78bfa", size=24, shape="hexagon", title=f"ATT&CK Tactic: {tac}")
            g.add_edge(nid, tnid, title="belongs-to", color="#7c3aed")

    if ttp_nodes and ioc_nodes:
        primary_ttp = ttp_nodes[0]
        for nid in ioc_nodes[:40]:
            g.add_edge(nid, primary_ttp, title="indicates", color="#334155", dashes=True)
    return g


def export_pyvis_graph(
    graph: nx.DiGraph,
    output_path: Optional[str | Path] = None,
    height: str = "560px",
    dark_mode: bool = True,
) -> str:
    bgcolor = "#0B1220" if dark_mode else "#f8fafc"
    fontcolor = "#F1F5F9" if dark_mode else "#0f172a"
    net = Network(
        height=height,
        width="100%",
        bgcolor=bgcolor,
        font_color=fontcolor,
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
            "stabilization": {"iterations": 100}
          },
          "interaction": {"hover": true, "tooltipDelay": 100, "navigationButtons": true, "keyboard": true},
          "edges": {"arrows": {"to": {"enabled": true, "scaleFactor": 0.6}}, "smooth": {"type": "dynamic"}}
        }
        """
    )
    html_str = net.generate_html()
    if output_path is not None:
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(html_str, encoding="utf-8")
    return html_str


def export_benchmark_chart(eval_summary: Dict[str, Any], output_path: str | Path) -> Path:
    b1 = eval_summary["aggregate"]["B1_Regex_Only"]
    hyb = eval_summary["aggregate"]["Proposed_Hybrid"]
    cmp_m = eval_summary["aggregate"]["comparison"]
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13, 5.2), dpi=160)
    labels = ["IoC\nPrecision", "IoC\nRecall", "IoC\nF1", "TTP\nMacro-F1", "Evidence\nGrounding"]
    b1_vals = [b1["ioc_precision"] * 100, b1["ioc_recall"] * 100, b1["ioc_f1"] * 100, b1["ttp_macro_f1"] * 100, b1["avg_evidence_grounding_rate_pct"]]
    hyb_vals = [hyb["ioc_precision"] * 100, hyb["ioc_recall"] * 100, hyb["ioc_f1"] * 100, hyb["ttp_macro_f1"] * 100, hyb["avg_evidence_grounding_rate_pct"]]
    x = list(range(len(labels)))
    w = 0.36
    bars1 = ax1.bar([i - w / 2 for i in x], b1_vals, width=w, color="#94a3b8", label="B1: Regex-Only")
    bars2 = ax1.bar([i + w / 2 for i in x], hyb_vals, width=w, color="#0d9488", label="CTI-Verify v4.0")
    ax1.set_xticks(x); ax1.set_xticklabels(labels, fontsize=9.5); ax1.set_ylim(0, 114)
    ax1.set_ylabel("Score (%)"); ax1.set_title("Extraction, Mapping & Grounding Quality", fontweight="bold", color="#0f2942")
    ax1.grid(axis="y", linestyle="--", alpha=0.35); ax1.set_axisbelow(True); ax1.legend(frameon=False, loc="upper left")
    for b in bars1: ax1.text(b.get_x() + b.get_width() / 2, b.get_height() + 1.8, f"{b.get_height():.1f}%", ha="center", fontsize=7.5)
    for b in bars2: ax1.text(b.get_x() + b.get_width() / 2, b.get_height() + 1.8, f"{b.get_height():.1f}%", ha="center", fontsize=7.5, fontweight="bold", color="#0f766e")

    err_labels = ["Unsupported-IoC\nFalse Positives", "STIX 2.1 Schema\nError Rate (%)"]
    b1_errs = [b1["ioc_fp"], b1["avg_schema_error_rate_pct"]]
    hyb_errs = [hyb["ioc_fp"], hyb["avg_schema_error_rate_pct"]]
    eb1 = ax2.bar([0 - w / 2, 1 - w / 2], b1_errs, width=w, color="#f59e0b", label="B1: Regex-Only")
    eb2 = ax2.bar([0 + w / 2, 1 + w / 2], hyb_errs, width=w, color="#15803d", label="CTI-Verify v4.0")
    ax2.set_xticks([0, 1]); ax2.set_xticklabels(err_labels, fontsize=9.5)
    ax2.set_ylim(0, max(max(b1_errs), 20) * 1.24)
    ax2.set_ylabel("Count / Error Rate (%)"); ax2.set_title("False Positives & Schema Errors (Lower = Better)", fontweight="bold", color="#0f2942")
    ax2.grid(axis="y", linestyle="--", alpha=0.35); ax2.set_axisbelow(True); ax2.legend(frameon=False, loc="upper left")
    for b in eb1: ax2.text(b.get_x() + b.get_width() / 2, b.get_height() + 2.0, f"{b.get_height():.1f}", ha="center", fontsize=8)
    for b in eb2: ax2.text(b.get_x() + b.get_width() / 2, b.get_height() + 2.0, f"{b.get_height():.1f}", ha="center", fontsize=8, fontweight="bold", color="#166534")

    fig.suptitle(
        f"CTI-Verify v4.0 RO3 Benchmark ({eval_summary.get('advisory_count', 0)} CISA Advisories)  |  "
        f"Precision Gain: {cmp_m['ioc_precision_gain_abs_pct']:+.2f} pp  |  FP Reduction: {cmp_m['unsupported_ioc_fp_reduction_pct']:.1f}%",
        fontsize=12.5, fontweight="bold", color="#0f2942", y=0.99,
    )
    plt.tight_layout(rect=[0, 0, 1, 0.94])
    fig.savefig(out, dpi=160); plt.close(fig)
    return out


def export_ablation_and_pr_chart(eval_summary: Dict[str, Any], output_path: str | Path) -> Path:
    agg = eval_summary["aggregate"]
    b1 = agg["B1_Regex_Only"]
    tfidf = agg.get("Mode_C_Fast_TFIDF", agg["Proposed_Hybrid"])
    minilm = agg.get("Mode_C_Semantic_MiniLM")
    pr_curves = eval_summary.get("pr_curves", {})
    out = Path(output_path); out.parent.mkdir(parents=True, exist_ok=True)

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13.5, 5.4), dpi=160)
    metrics = ["IoC\nPrecision", "IoC\nF1", "TTP\nPrecision", "TTP\nRecall", "TTP\nMacro-F1"]
    x = list(range(len(metrics)))
    series = [
        ("B1: Regex-Only", "#94a3b8", [b1["ioc_precision"] * 100, b1["ioc_f1"] * 100, b1["ttp_precision"] * 100, b1["ttp_recall"] * 100, b1["ttp_macro_f1"] * 100]),
        ("Mode C-Fast (TF-IDF)", "#0d9488", [tfidf["ioc_precision"] * 100, tfidf["ioc_f1"] * 100, tfidf["ttp_precision"] * 100, tfidf["ttp_recall"] * 100, tfidf["ttp_macro_f1"] * 100]),
    ]
    if minilm is not None:
        series.append(("Mode C-Semantic (MiniLM)", "#4f46e5", [minilm["ioc_precision"] * 100, minilm["ioc_f1"] * 100, minilm["ttp_precision"] * 100, minilm["ttp_recall"] * 100, minilm["ttp_macro_f1"] * 100]))
    w = 0.78 / len(series)
    for si, (label, color, vals) in enumerate(series):
        offset = (si - (len(series) - 1) / 2) * w
        bars = ax1.bar([i + offset for i in x], vals, width=w, color=color, label=label)
        for b in bars: ax1.text(b.get_x() + b.get_width() / 2, b.get_height() + 1.4, f"{b.get_height():.1f}", ha="center", fontsize=6.5)
    ax1.set_xticks(x); ax1.set_xticklabels(metrics, fontsize=9.5); ax1.set_ylim(0, 114)
    ax1.set_ylabel("Score (%)"); ax1.set_title("3-Way Ablation (Standard CISA)", fontweight="bold", color="#0f2942")
    ax1.grid(axis="y", linestyle="--", alpha=0.35); ax1.set_axisbelow(True); ax1.legend(frameon=False, fontsize=8.5, loc="lower left")

    for key, label, color, style in [("tfidf", "Mode C-Fast (TF-IDF)", "#0d9488", "o-"), ("minilm", "Mode C-Semantic (MiniLM)", "#4f46e5", "s--")]:
        pts = pr_curves.get(key) or []
        if not pts: continue
        ax2.plot([p["recall"] * 100 for p in pts], [p["precision"] * 100 for p in pts], style, color=color, linewidth=2.0, markersize=5, label=label)
    ax2.set_xlabel("Enterprise ATT&CK Recall (%)"); ax2.set_ylabel("Enterprise ATT&CK Precision (%)")
    ax2.set_xlim(0, 105); ax2.set_ylim(0, 105)
    ax2.set_title("Threshold-Sweep Precision–Recall Curve (TTPs)", fontweight="bold", color="#0f2942")
    ax2.grid(True, linestyle="--", alpha=0.35); ax2.legend(frameon=False, fontsize=8.5, loc="lower left")

    fig.suptitle(f"CTI-Verify v4.0 Semantic Ablation ({eval_summary.get('advisory_count', 0)} CISA Advisories)", fontsize=12.5, fontweight="bold", color="#0f2942", y=0.99)
    plt.tight_layout(rect=[0, 0, 1, 0.94]); fig.savefig(out, dpi=160); plt.close(fig)
    return out


def export_blind_vs_standard_chart(eval_summary: Dict[str, Any], output_path: str | Path) -> Path:
    """Export 2-panel Standard vs. Blind-Prose (Zero ATT&CK IDs/Tables) comparison PNG."""
    std = eval_summary["aggregate"]
    blind = eval_summary.get("blind_benchmark", {}).get("aggregate", {})
    out = Path(output_path); out.parent.mkdir(parents=True, exist_ok=True)

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13.8, 5.4), dpi=160)

    # Panel 1: Standard (with explicit CISA IDs & tables)
    std_items = [
        ("B1\nRegex", std["B1_Regex_Only"], "#94a3b8"),
        ("Mode C-Fast\n(TF-IDF)", std.get("Mode_C_Fast_TFIDF", std["Proposed_Hybrid"]), "#0d9488"),
    ]
    if "Mode_C_Semantic_MiniLM" in std:
        std_items.append(("Mode C-Sem\n(MiniLM)", std["Mode_C_Semantic_MiniLM"], "#4f46e5"))
    sx = list(range(len(std_items)))
    sw = 0.25
    for mi, (mkey, mlabel, alpha) in enumerate([("ttp_precision", "Precision", 0.65), ("ttp_recall", "Recall", 0.85), ("ttp_macro_f1", "Macro-F1", 1.0)]):
        vals = [it[1][mkey] * 100 for it in std_items]
        bars = ax1.bar([i + (mi - 1) * sw for i in sx], vals, width=sw, label=mlabel, color=["#38bdf8", "#0d9488", "#0f2942"][mi], alpha=alpha)
        for b in bars: ax1.text(b.get_x() + b.get_width() / 2, b.get_height() + 1.2, f"{b.get_height():.1f}", ha="center", fontsize=6.5)
    ax1.set_xticks(sx); ax1.set_xticklabels([it[0] for it in std_items], fontsize=9)
    ax1.set_ylim(0, 112); ax1.set_ylabel("ATT&CK Score (%)")
    ax1.set_title("Standard CISA Advisories (With IDs)", fontweight="bold", color="#0f2942")
    ax1.grid(axis="y", linestyle="--", alpha=0.35); ax1.set_axisbelow(True); ax1.legend(frameon=False, fontsize=8, loc="upper left")

    # Panel 2: Blind-Prose (ALL ATT&CK IDs & summary tables stripped)
    bl_order = [
        ("B1_Blind_Regex", "B1 Blind\nRegex"),
        ("Mode_C_Fast_TFIDF_Blind", "TF-IDF\nBlind"),
        ("Mode_C_Semantic_MiniLM_Blind", "MiniLM\nBlind"),
        ("Mode_C_Rerank_Blind", "MiniLM+\nRerank"),
    ]
    bl_items = [(label, blind[k]) for k, label in bl_order if k in blind]
    if bl_items:
        bx = list(range(len(bl_items)))
        for mi, (mkey, mlabel, alpha) in enumerate([("ttp_precision", "Precision", 0.65), ("ttp_recall", "Recall", 0.85), ("ttp_macro_f1", "Macro-F1", 1.0)]):
            vals = [it[1][mkey] * 100 for it in bl_items]
            bars = ax2.bar([i + (mi - 1) * sw for i in bx], vals, width=sw, label=mlabel, color=["#38bdf8", "#0d9488", "#4f46e5"][mi], alpha=alpha)
            for b in bars: ax2.text(b.get_x() + b.get_width() / 2, b.get_height() + 1.2, f"{b.get_height():.1f}", ha="center", fontsize=6.5)
        ax2.set_xticks(bx); ax2.set_xticklabels([it[0] for it in bl_items], fontsize=9)
        ax2.set_ylim(0, 112); ax2.set_ylabel("ATT&CK Score (%)")
        ax2.set_title("Blind-Prose Benchmark (ZERO ATT&CK IDs / Tables)", fontweight="bold", color="#b91c1c")
        ax2.grid(axis="y", linestyle="--", alpha=0.35); ax2.set_axisbelow(True); ax2.legend(frameon=False, fontsize=8, loc="upper left")
    else:
        ax2.text(0.5, 0.5, "Run `cti-verify eval --ablation --blind`", ha="center", va="center", transform=ax2.transAxes)

    fig.suptitle(
        f"Leakage-Free Dual Evaluation: Standard vs. Blind-Prose ({eval_summary.get('advisory_count', 0)} CISA Advisories)",
        fontsize=12.5, fontweight="bold", color="#0f2942", y=0.99,
    )
    plt.tight_layout(rect=[0, 0, 1, 0.94]); fig.savefig(out, dpi=160); plt.close(fig)
    return out
