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
import logging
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
from sigma.backends.elasticsearch import LuceneBackend
from sigma.backends.splunk import SplunkBackend
from sigma.rule import SigmaRule

logger = logging.getLogger(__name__)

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
        "name": f"CTI-Verify v4.5 — {doc_id}",
        "versions": {"attack": "16", "navigator": "4.5", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": (
            f"Verified MITRE ATT&CK Enterprise techniques extracted from {doc_id} "
            f"by CTI-Verify v4.5. Verified={len(verified_ttps)}, Review={len(flagged_ttps or [])}."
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
            {"name": "tool", "value": "CTI-Verify v4.5"},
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
            f"Auto-generated Sigma rule from CTI-Verify v4.5 covering {len(verified_iocs)} "
            f"verified IoCs and {len(verified_ttps)} ATT&CK techniques from {doc_id}."
        ),
        "author": "CTI-Verify v4.5 (IDB30102 Group O)",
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
        f'        description = "Verified indicators extracted from {safe_id} by CTI-Verify v4.5"',
        '        author = "CTI-Verify v4.5 (IDB30102 Group O)"',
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
            "info": f"CTI-Verify v4.5 — {doc_id} (Filtered {len(excluded_iocs or [])} benign IoCs)",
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
    extra_files: Optional[Dict[str, str]] = None,
) -> bytes:
    """Bundle all validated SOC artifacts (+ optional plugin outputs) into a single `.zip`."""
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
        for rel_name, content in (extra_files or {}).items():
            zf.writestr(rel_name, str(content))
    zip_bytes = buf.getvalue()
    if output_path is not None:
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(zip_bytes)
    return zip_bytes


def _load_vendored_vis_js() -> str:
    """Load locally vendored vis-network.min.js for 100% offline standalone HTML graphs."""
    vendor_js = Path(__file__).resolve().parent / "web" / "vendor" / "vis-network.min.js"
    if vendor_js.exists():
        return vendor_js.read_text(encoding="utf-8")
    # Fallback to pyvis's bundled copy if vendor folder missing
    try:
        import pyvis  # noqa: PLC0415

        candidate = Path(pyvis.__file__).resolve().parent / "templates" / "lib" / "vis-9.1.2" / "vis-network.min.js"
        if candidate.exists():
            return candidate.read_text(encoding="utf-8")
    except Exception as exc:
        logger.debug("Fallback pyvis vis-network lookup failed: %s", exc)
    return ""


def _node_style_map() -> Dict[str, Dict[str, str]]:
    return {
        "report": {"label": "Report", "color": "#14B8A6", "bg": "#0D3B38", "border": "#2DD4BF", "shape": "box"},
        "advisory": {"label": "Advisory", "color": "#14B8A6", "bg": "#0D3B38", "border": "#2DD4BF", "shape": "box"},
        "ioc": {"label": "Verified IoC", "color": "#38BDF8", "bg": "#0C2A44", "border": "#38BDF8", "shape": "dot"},
        "ioc_rmm": {"label": "Dual-Use LOLRMM", "color": "#F59E0B", "bg": "#3A2607", "border": "#FBBF24", "shape": "dot"},
        "ioc_cdn": {"label": "CDN Payload", "color": "#EC4899", "bg": "#3B1028", "border": "#F472B6", "shape": "dot"},
        "ioc_ddns": {"label": "DDNS Infra", "color": "#F97316", "bg": "#3B1C08", "border": "#FB923C", "shape": "dot"},
        "ioc_shared": {"label": "Shared Infra", "color": "#818CF8", "bg": "#1E1B4B", "border": "#A5B4FC", "shape": "dot"},
        "ttp": {"label": "ATT&CK TTP", "color": "#10B981", "bg": "#063729", "border": "#34D399", "shape": "diamond"},
        "tactic": {"label": "ATT&CK Tactic", "color": "#A78BFA", "bg": "#24194A", "border": "#C4B5FD", "shape": "hexagon"},
        "shared_cve": {"label": "Shared CVE", "color": "#F43F5E", "bg": "#3D0D1A", "border": "#FB7185", "shape": "triangle"},
        "shared_ioc": {"label": "Shared IoC", "color": "#38BDF8", "bg": "#0C2A44", "border": "#38BDF8", "shape": "dot"},
        "shared_ttp": {"label": "Shared TTP", "color": "#A78BFA", "bg": "#24194A", "border": "#C4B5FD", "shape": "diamond"},
    }


def graph_to_vis_json(graph: nx.DiGraph, max_ioc_nodes: Optional[int] = None) -> Dict[str, Any]:
    """Convert a NetworkX DiGraph into structured JSON ready for vis-network & the SOC drawer."""
    styles = _node_style_map()
    ioc_types = {"ioc", "ioc_rmm", "ioc_cdn", "ioc_ddns", "ioc_shared"}
    all_ioc_ids = [str(nid) for nid, attrs in graph.nodes(data=True) if str(attrs.get("node_type", "ioc")) in ioc_types]
    total_iocs = len(all_ioc_ids)
    allowed_iocs: Optional[set[str]] = None
    display_cap: Dict[str, Any] = {"capped": False, "shown_iocs": total_iocs, "total_iocs": total_iocs}

    if max_ioc_nodes is not None and total_iocs > max_ioc_nodes:
        # Prioritize dual-use/flagged/non-hash IoCs over bulk SHA-256 hashes for crisp 60fps graphs
        def _ioc_priority(nid: str) -> tuple[int, int, str]:
            attrs = graph.nodes[nid]
            nt = str(attrs.get("node_type", "ioc"))
            meta = attrs.get("meta") or {}
            val = str(meta.get("value") or meta.get("title") or nid)
            is_flagged = 0 if nt != "ioc" else 1
            is_non_hash = 0 if len(val) < 32 else 1
            return (is_flagged, is_non_hash, nid)

        kept = sorted(all_ioc_ids, key=_ioc_priority)[:max_ioc_nodes]
        allowed_iocs = set(kept)
        display_cap = {"capped": True, "shown_iocs": len(kept), "total_iocs": total_iocs}

    nodes_out: List[Dict[str, Any]] = []
    included_ids: set[str] = set()
    for nid, attrs in graph.nodes(data=True):
        snid = str(nid)
        ntype = str(attrs.get("node_type", "ioc"))
        if allowed_iocs is not None and ntype in ioc_types and snid not in allowed_iocs:
            continue
        included_ids.add(snid)
        st = styles.get(ntype, styles["ioc"])
        color_hex = str(attrs.get("color", st["color"]))
        shape = str(attrs.get("shape", st["shape"]))
        size = int(attrs.get("size", 16))
        meta = dict(attrs.get("meta") or {})
        meta.setdefault("id", str(nid))
        meta.setdefault("node_type", ntype)
        meta.setdefault("category_label", st["label"])
        font_cfg: Dict[str, Any] = {
            "color": "#F1F5F9" if shape in {"box", "hexagon"} else "#CBD5E1",
            "size": 12 if shape == "box" else 10,
            "face": "ui-sans-serif, system-ui, -apple-system, Segoe UI, sans-serif",
        }
        if shape == "box":
            color_obj: Dict[str, Any] = {
                "background": st["bg"],
                "border": st["border"],
                "highlight": {"background": color_hex, "border": "#FFFFFF"},
                "hover": {"background": color_hex, "border": "#E2E8F0"},
            }
            font_cfg["bold"] = True
        else:
            color_obj = {
                "background": color_hex,
                "border": st["border"],
                "highlight": {"background": "#FFFFFF", "border": color_hex},
                "hover": {"background": st["border"], "border": "#FFFFFF"},
            }
        is_long_hash = ntype in {"ioc", "shared_ioc"} and len(str(meta.get("value") or meta.get("title") or "")) >= 32
        nodes_out.append(
            {
                "id": str(nid),
                "label": str(attrs.get("label", nid)),
                "node_type": ntype,
                "category_label": st["label"],
                "shape": shape,
                "size": size,
                "color": color_obj,
                "borderWidth": 2 if shape in {"box", "hexagon"} else 1.5,
                "font": font_cfg,
                "title": str(attrs.get("title", attrs.get("label", nid))),
                "hide_label_at_default": is_long_hash,
                "meta": meta,
            }
        )

    edges_out: List[Dict[str, Any]] = []
    for idx, (src, dst, attrs) in enumerate(graph.edges(data=True)):
        if str(src) not in included_ids or str(dst) not in included_ids:
            continue
        label = str(attrs.get("title", ""))
        edge_color = str(attrs.get("color", "#334155"))
        edges_out.append(
            {
                "id": f"e::{idx}",
                "from": str(src),
                "to": str(dst),
                "relation": label,
                "title": label,
                "dashes": bool(attrs.get("dashes", False)),
                "color": {
                    "color": edge_color,
                    "highlight": "#14B8A6",
                    "hover": "#2DD4BF",
                    "opacity": 0.62 if not attrs.get("dashes") else 0.35,
                },
                "width": 1.1 if attrs.get("dashes") else 1.4,
            }
        )

    # Type summary counts for dynamic filter pills & legend
    counts: Dict[str, int] = {}
    for n in nodes_out:
        nt = n["node_type"]
        counts[nt] = counts.get(nt, 0) + 1
    types_present = [
        {"type": nt, "label": styles.get(nt, {}).get("label", nt), "color": styles.get(nt, {}).get("color", "#38BDF8"), "count": cnt}
        for nt, cnt in counts.items()
    ]
    return {"nodes": nodes_out, "edges": edges_out, "types": types_present, "display_cap": display_cap}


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
        meta={
            "title": doc_id,
            "entity_kind": "STIX Report",
            "verified_iocs": len(verified_iocs),
            "verified_ttps": len(verified_ttps),
            "verdict": "verified",
            "rationale": "Root CTI advisory bundle validated via OASIS STIX 2.1 validator (0 schema errors).",
        },
    )
    ioc_nodes: List[str] = []
    for ioc in verified_iocs:
        val = str(ioc["value"])
        itype = str(ioc["ioc_type"])
        verdict = str(ioc.get("verdict", "retained"))
        nid = f"ioc::{itype}::{val}"
        short_label = val if len(val) <= 22 else f"{val[:10]}...{val[-7:]}"
        if verdict == "retained_flagged_dual_use_rmm":
            color, ntype = "#F59E0B", "ioc_rmm"
        elif verdict == "retained_flagged_cdn_payload":
            color, ntype = "#EC4899", "ioc_cdn"
        elif verdict == "retained_flagged_ddns":
            color, ntype = "#F97316", "ioc_ddns"
        elif verdict == "retained_flagged_shared_infra":
            color, ntype = "#818CF8", "ioc_shared"
        else:
            color, ntype = "#38BDF8", "ioc"
        wl_note = f"\nAnnotation: {ioc.get('warninglist_name')}" if ioc.get("warninglist_name") else ""
        g.add_node(
            nid,
            label=short_label,
            node_type=ntype,
            color=color,
            size=14,
            shape="dot",
            title=f"{itype.upper()}: {val}\nVerdict: {verdict}\nConf: {float(ioc.get('confidence', 1.0)):.2f}\nSpan: [{ioc.get('start_char')}:{ioc.get('end_char')}]{wl_note}",
            meta={
                "title": val,
                "entity_kind": f"IoC · {itype.upper()}",
                "ioc_type": itype,
                "value": val,
                "raw_match": str(ioc.get("raw_match", val)),
                "verdict": verdict,
                "confidence": round(float(ioc.get("confidence", 1.0)), 3),
                "start_char": ioc.get("start_char"),
                "end_char": ioc.get("end_char"),
                "warninglist_name": ioc.get("warninglist_name") or "",
                "rationale": str(ioc.get("reason") or "Passed CIRCL MISP Warninglists & CIDR/LOLRMM gates."),
                "source_sentence": str(ioc.get("source_sentence") or ""),
            },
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
        short_name = name if len(name) <= 22 else f"{name[:19]}..."
        g.add_node(
            nid,
            label=f"{aid}\n{short_name}",
            node_type="ttp",
            color="#10B981",
            size=20,
            shape="diamond",
            title=f"{aid} — {name}\nTactic: {t.get('tactic')}\nConf: {float(t.get('confidence', 0)):.2f}\n{t.get('justification', '')}",
            meta={
                "title": f"{aid} — {name}",
                "entity_kind": "MITRE ATT&CK Technique",
                "attack_id": aid,
                "name": name,
                "tactic": str(t.get("tactic", "Enterprise")),
                "match_method": str(t.get("match_method", "hybrid")),
                "verdict": "verified_ttp",
                "confidence": round(float(t.get("confidence", 0.0)), 3),
                "start_char": t.get("start_char"),
                "end_char": t.get("end_char"),
                "rationale": str(t.get("justification") or ""),
                "source_sentence": str(t.get("source_sentence") or ""),
            },
        )
        g.add_edge(report_node, nid, title="evidences", color="#14B8A6")
        ttp_nodes.append(nid)
        for tac in [x.strip() for x in str(t.get("tactic", "Enterprise")).split(",") if x.strip()]:
            tnid = f"tactic::{tac}"
            if tnid not in seen_tactics:
                seen_tactics.add(tnid)
                g.add_node(
                    tnid,
                    label=tac,
                    node_type="tactic",
                    color="#A78BFA",
                    size=23,
                    shape="hexagon",
                    title=f"ATT&CK Tactic: {tac}",
                    meta={
                        "title": tac,
                        "entity_kind": "MITRE ATT&CK Tactic",
                        "tactic": tac,
                        "verdict": "taxonomy",
                        "rationale": "Enterprise ATT&CK tactic grouping linked verified techniques.",
                    },
                )
            g.add_edge(nid, tnid, title="belongs-to", color="#8B5CF6")

    if ttp_nodes and ioc_nodes:
        primary_ttp = ttp_nodes[0]
        for nid in ioc_nodes[:40]:
            g.add_edge(nid, primary_ttp, title="indicates", color="#334155", dashes=True)
    return g


def export_pyvis_graph(
    graph: nx.DiGraph,
    output_path: Optional[str | Path] = None,
    height: str = "100vh",
    dark_mode: bool = True,
    title: str = "CTI-Verify — Interactive Threat Graph",
    subtitle: str = "100% Offline Dark SOC Graph",
) -> str:
    """Render a full-bleed 100vw × 100vh dark obsidian interactive threat graph (zero CDNs, zero PyVis chrome)."""
    del height, dark_mode  # Always render the cohesive full-bleed dark SOC obsidian graph
    vis_js = _load_vendored_vis_js().replace("</script", "<\\/script")
    vis_data = graph_to_vis_json(graph, max_ioc_nodes=120)
    payload_json = json.dumps(vis_data, ensure_ascii=False).replace("</", "<\\/")
    node_count = len(vis_data["nodes"])
    edge_count = len(vis_data["edges"])
    cap_info = vis_data.get("display_cap") or {}
    cap_pill = (
        f'<span class="cap-pill glass">Showing {cap_info.get("shown_iocs", 0)} of {cap_info.get("total_iocs", 0)} IoCs (60fps cap)</span>'
        if cap_info.get("capped")
        else ""
    )
    safe_title = _esc(title)
    safe_sub = _esc(subtitle or f"{node_count} nodes · {edge_count} edges · Offline")

    html_str = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>{safe_title}</title>
  <style>
    :root {{
      --canvas: #070D19;
      --surface: rgba(15, 23, 42, 0.90);
      --surface-solid: #0F172A;
      --surface-elev: #152036;
      --border: #1E293B;
      --border-hi: #334155;
      --text: #F1F5F9;
      --muted: #A5B4C8;
      --dim: #94A3B8;
      --teal: #14B8A6;
      --teal-soft: rgba(20, 184, 166, 0.14);
      --emerald: #10B981;
      --amber: #F59E0B;
      --rose: #F43F5E;
      --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, "Liberation Mono", monospace;
    }}
    * {{ box-sizing: border-box; }}
    html, body {{
      margin: 0;
      padding: 0;
      width: 100vw;
      height: 100vh;
      overflow: hidden;
      background: radial-gradient(circle at 50% 42%, #0C1628 0%, var(--canvas) 72%);
      color: var(--text);
      font-family: ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
      color-scheme: dark;
    }}
    #graph-canvas {{
      position: fixed;
      inset: 0;
      width: 100vw;
      height: 100vh;
      outline: none;
    }}
    /* Subtle obsidian dot-grid behind graph */
    .grid-bg {{
      position: fixed;
      inset: 0;
      pointer-events: none;
      background-image: radial-gradient(rgba(148, 163, 184, 0.08) 1px, transparent 1px);
      background-size: 28px 28px;
      z-index: 0;
    }}
    #graph-canvas {{ z-index: 1; }}
    .glass {{
      background: var(--surface);
      backdrop-filter: blur(12px);
      -webkit-backdrop-filter: blur(12px);
      border: 1px solid var(--border);
      box-shadow: 0 12px 32px rgba(2, 6, 23, 0.55);
    }}
    /* Top-Left Floating HUD */
    .hud-top {{
      position: fixed;
      top: 16px;
      left: 16px;
      right: 368px;
      max-width: 820px;
      z-index: 20;
      display: flex;
      flex-direction: column;
      gap: 8px;
      pointer-events: none;
    }}
    .hud-row {{
      display: flex;
      align-items: center;
      flex-wrap: wrap;
      gap: 8px;
      pointer-events: auto;
    }}
    .brand-pill {{
      display: inline-flex;
      align-items: center;
      gap: 10px;
      padding: 8px 14px;
      border-radius: 10px;
    }}
    .pulse-dot {{
      width: 8px;
      height: 8px;
      border-radius: 999px;
      background: var(--teal);
      box-shadow: 0 0 10px var(--teal);
      flex-shrink: 0;
    }}
    .brand-title {{ font-size: 0.88rem; font-weight: 700; letter-spacing: -0.01em; color: var(--text); }}
    .brand-sub {{ font-size: 0.74rem; color: var(--muted); border-left: 1px solid var(--border-hi); padding-left: 10px; }}
    .search-wrap {{
      display: inline-flex;
      align-items: center;
      gap: 7px;
      padding: 6px 11px;
      border-radius: 10px;
      min-width: 220px;
      flex: 0 1 280px;
    }}
    .search-wrap svg {{ width: 14px; height: 14px; color: var(--dim); flex-shrink: 0; }}
    .search-wrap input {{
      background: transparent;
      border: none;
      outline: none;
      color: var(--text);
      font-size: 0.8rem;
      width: 100%;
    }}
    .search-wrap input::placeholder {{ color: var(--dim); }}
    .filter-pills {{ display: flex; flex-wrap: wrap; gap: 6px; }}
    .pill-btn {{
      display: inline-flex;
      align-items: center;
      gap: 6px;
      padding: 5px 10px;
      border-radius: 999px;
      border: 1px solid var(--border);
      background: rgba(15, 23, 42, 0.84);
      backdrop-filter: blur(10px);
      color: var(--muted);
      font-size: 0.73rem;
      font-weight: 600;
      cursor: pointer;
      transition: border-color 140ms ease, color 140ms ease, background 140ms ease;
    }}
    .pill-btn:hover {{ border-color: var(--border-hi); color: var(--text); }}
    .pill-btn.active {{ border-color: var(--teal); background: var(--teal-soft); color: #5EEAD4; }}
    .pill-dot {{ width: 7px; height: 7px; border-radius: 999px; flex-shrink: 0; }}
    /* Bottom-Left Compact Legend */
    .hud-legend {{
      position: fixed;
      bottom: 16px;
      left: 16px;
      z-index: 20;
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 12px;
      padding: 7px 13px;
      border-radius: 10px;
      font-size: 0.73rem;
      color: var(--muted);
      max-width: calc(100vw - 260px);
    }}
    .legend-item {{ display: inline-flex; align-items: center; gap: 6px; white-space: nowrap; }}
    .legend-item b {{ color: var(--text); font-weight: 600; }}
    /* Bottom-Right Minimal Monochrome Controls */
    .hud-controls {{
      position: fixed;
      bottom: 16px;
      right: 16px;
      z-index: 20;
      display: inline-flex;
      align-items: center;
      gap: 4px;
      padding: 5px;
      border-radius: 10px;
      transition: right 220ms cubic-bezier(0.22, 1, 0.36, 1);
    }}
    body.drawer-open .hud-controls {{ right: 358px; }}
    .ctrl-btn {{
      position: relative;
      width: 32px;
      height: 32px;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      border: 1px solid transparent;
      background: transparent;
      color: var(--muted);
      border-radius: 7px;
      cursor: pointer;
      transition: background 120ms ease, color 120ms ease, border-color 120ms ease;
    }}
    .ctrl-btn[data-tip]::after {{
      content: attr(data-tip);
      position: absolute;
      bottom: calc(100% + 8px);
      left: 50%;
      transform: translateX(-50%);
      pointer-events: none;
      white-space: nowrap;
      z-index: 40;
      padding: 4px 8px;
      border-radius: 6px;
      font-size: 0.68rem;
      font-weight: 600;
      background: rgba(15, 23, 42, 0.96);
      border: 1px solid var(--border-hi);
      color: var(--text);
      box-shadow: 0 6px 16px rgba(0, 0, 0, 0.45);
      opacity: 0;
      transition: opacity 110ms ease;
    }}
    .ctrl-btn[data-tip]:hover::after,
    .ctrl-btn[data-tip]:focus-visible::after {{
      opacity: 1;
    }}
    .ctrl-btn:hover {{ background: var(--surface-elev); color: var(--text); border-color: var(--border-hi); }}
    .ctrl-btn.active {{ background: var(--teal-soft); color: #5EEAD4; border-color: rgba(20, 184, 166, 0.45); }}
    .ctrl-btn svg {{ width: 15px; height: 15px; }}
    .ctrl-sep {{ width: 1px; height: 18px; background: var(--border); margin: 0 2px; }}
    /* Slide-Out Right Node Inspector Drawer */
    .inspector {{
      position: fixed;
      top: 0;
      right: 0;
      bottom: 0;
      width: 344px;
      z-index: 30;
      border-radius: 0;
      border-top: none;
      border-right: none;
      border-bottom: none;
      display: flex;
      flex-direction: column;
      transform: translateX(360px);
      opacity: 0;
      pointer-events: none;
      transition: transform 220ms cubic-bezier(0.22, 1, 0.36, 1), opacity 180ms ease;
    }}
    ::-webkit-scrollbar {{ width: 7px; height: 7px; }}
    ::-webkit-scrollbar-track {{ background: #070D19; }}
    ::-webkit-scrollbar-thumb {{ background: #1E293B; border-radius: 999px; }}
    ::-webkit-scrollbar-thumb:hover {{ background: #334155; }}
    body.drawer-open .inspector {{
      transform: translateX(0);
      opacity: 1;
      pointer-events: auto;
    }}
    .insp-head {{
      display: flex;
      align-items: flex-start;
      justify-content: space-between;
      gap: 10px;
      padding: 14px 16px 12px;
      border-bottom: 1px solid var(--border);
    }}
    .insp-badge {{
      display: inline-flex;
      align-items: center;
      gap: 6px;
      font-size: 0.68rem;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.06em;
      padding: 3px 8px;
      border-radius: 999px;
      margin-bottom: 6px;
      background: var(--teal-soft);
      color: #5EEAD4;
      border: 1px solid rgba(20, 184, 166, 0.32);
    }}
    .insp-title {{
      font-size: 0.94rem;
      font-weight: 700;
      color: var(--text);
      word-break: break-word;
      font-family: var(--mono);
      line-height: 1.35;
    }}
    .insp-close {{
      width: 28px;
      height: 28px;
      flex-shrink: 0;
      border-radius: 7px;
      border: 1px solid var(--border);
      background: transparent;
      color: var(--muted);
      cursor: pointer;
      display: inline-flex;
      align-items: center;
      justify-content: center;
    }}
    .insp-close:hover {{ background: var(--surface-elev); color: var(--text); }}
    .insp-body {{
      flex: 1;
      overflow-y: auto;
      padding: 14px 16px;
      display: flex;
      flex-direction: column;
      gap: 14px;
    }}
    .kv-grid {{
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 8px;
    }}
    .kv-box {{
      background: rgba(7, 13, 25, 0.72);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 8px 10px;
    }}
    .kv-k {{ font-size: 0.67rem; text-transform: uppercase; letter-spacing: 0.05em; color: var(--dim); }}
    .kv-v {{ font-size: 0.8rem; font-weight: 600; color: var(--text); margin-top: 2px; font-family: var(--mono); word-break: normal; overflow-wrap: break-word; }}
    .cap-pill {{ display: inline-flex; align-items: center; padding: 6px 10px; border-radius: 10px; font-size: 0.72rem; font-weight: 700; color: #FCD34D; }}
    .sect-lbl {{ font-size: 0.7rem; font-weight: 700; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); margin-bottom: 6px; }}
    .quote-box {{
      background: rgba(7, 13, 25, 0.8);
      border: 1px solid var(--border);
      border-left: 3px solid var(--teal);
      border-radius: 8px;
      padding: 10px 12px;
      font-size: 0.79rem;
      line-height: 1.5;
      color: #CBD5E1;
      white-space: pre-wrap;
      word-break: break-word;
    }}
    .nbr-list {{ display: flex; flex-direction: column; gap: 5px; }}
    .nbr-item {{
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      padding: 7px 10px;
      border-radius: 7px;
      background: rgba(7, 13, 25, 0.65);
      border: 1px solid var(--border);
      color: var(--text);
      font-size: 0.76rem;
      cursor: pointer;
      text-align: left;
      width: 100%;
    }}
    .nbr-item:hover {{ border-color: var(--teal); background: var(--teal-soft); }}
    .nbr-name {{ overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-family: var(--mono); }}
    .nbr-rel {{ font-size: 0.68rem; color: var(--dim); flex-shrink: 0; text-transform: uppercase; }}
    .vis-tooltip {{
      background: #0F172A !important;
      border: 1px solid #334155 !important;
      color: #E2E8F0 !important;
      border-radius: 8px !important;
      padding: 8px 10px !important;
      font-size: 12px !important;
      font-family: ui-sans-serif, system-ui, sans-serif !important;
      box-shadow: 0 10px 24px rgba(0, 0, 0, 0.55) !important;
      white-space: pre-wrap !important;
      max-width: 320px !important;
    }}
    @media (max-width: 1360px) {{
      .hud-legend {{ display: none; }}
    }}
    @media (max-width: 820px) {{
      .hud-top {{ right: 16px; }}
      .hud-legend {{ display: none; }}
      .inspector {{ width: calc(100vw - 32px); }}
      body.drawer-open .hud-controls {{ right: 16px; bottom: auto; top: 16px; }}
    }}
  </style>
</head>
<body>
  <div class="grid-bg"></div>
  <div id="graph-canvas"></div>

  <div class="hud-top">
    <div class="hud-row">
      <div class="brand-pill glass">
        <span class="pulse-dot"></span>
        <span class="brand-title">{safe_title}</span>
        <span class="brand-sub">{safe_sub}</span>
      </div>
      {cap_pill}
      <div class="search-wrap glass">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/></svg>
        <input id="graph-search" type="text" placeholder="Search IoC, TTP, CVE, tactic..." autocomplete="off" />
      </div>
    </div>
    <div id="filter-pills" class="filter-pills"></div>
  </div>

  <div id="hud-legend" class="hud-legend glass"></div>

  <div class="hud-controls glass" role="toolbar" aria-label="Graph controls">
    <button id="btn-zoom-in" class="ctrl-btn" data-tip="Zoom in (+)" aria-label="Zoom in (+)">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 5v14M5 12h14"/></svg>
    </button>
    <button id="btn-zoom-out" class="ctrl-btn" data-tip="Zoom out (−)" aria-label="Zoom out (−)">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M5 12h14"/></svg>
    </button>
    <button id="btn-fit" class="ctrl-btn" data-tip="Fit to screen (F)" aria-label="Fit to screen (F)">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M3 8V5a2 2 0 0 1 2-2h3M16 3h3a2 2 0 0 1 2 2v3M21 16v3a2 2 0 0 1-2 2h-3M8 21H5a2 2 0 0 1-2-2v-3"/></svg>
    </button>
    <div class="ctrl-sep"></div>
    <button id="btn-physics" class="ctrl-btn active" aria-pressed="true" data-tip="Pause physics" aria-label="Pause physics">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M6 4h4v16H6zM14 4h4v16h-4z"/></svg>
    </button>
    <button id="btn-reset" class="ctrl-btn" data-tip="Reset filters &amp; view" aria-label="Reset filters &amp; view">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M3 12a9 9 0 1 0 3-6.7L3 8"/><path d="M3 3v5h5"/></svg>
    </button>
  </div>

  <aside id="inspector" class="inspector glass" aria-label="Node Inspector">
    <div class="insp-head">
      <div>
        <div id="insp-badge" class="insp-badge">ENTITY</div>
        <div id="insp-title" class="insp-title">Select a node</div>
      </div>
      <button id="insp-close" class="insp-close" title="Close (Esc)">
        <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2"><path d="M18 6 6 18M6 6l12 12"/></svg>
      </button>
    </div>
    <div id="insp-body" class="insp-body"></div>
  </aside>

  <script>{vis_js}</script>
  <script>
    (function () {{
      const DATA = {payload_json};
      const container = document.getElementById("graph-canvas");
      const nodeById = new Map(DATA.nodes.map((n) => [n.id, n]));

      const isCorr = DATA.nodes.some((n) => n.node_type === "advisory");
      const options = {{
        autoResize: true,
        nodes: {{
          margin: 8,
          shadow: {{ enabled: true, color: "rgba(0,0,0,0.45)", size: 10, x: 0, y: 4 }},
        }},
        edges: {{
          arrows: {{ to: {{ enabled: true, scaleFactor: 0.48 }} }},
          smooth: {{ type: "continuous", roundness: 0.25 }},
          selectionWidth: 1.5,
        }},
        physics: {{
          enabled: true,
          solver: "barnesHut",
          barnesHut: {{
            gravitationalConstant: isCorr ? -6000 : -6200,
            centralGravity: isCorr ? 0.22 : 0.25,
            springLength: isCorr ? 165 : 155,
            springConstant: isCorr ? 0.032 : 0.035,
            damping: 0.50,
            avoidOverlap: 0.60,
          }},
          maxVelocity: 20,
          minVelocity: 1.4,
          stabilization: {{ enabled: true, iterations: 100, updateInterval: 20, fit: false }},
        }},
        interaction: {{
          hover: true,
          tooltipDelay: 120,
          navigationButtons: false,
          keyboard: false,
          zoomSpeed: 0.85,
        }},
      }};

      const prefersReduced = Boolean(window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches);
      function seedNodePositions(nodes, edges = [], forceReset = false) {{
        const inner = [];
        const middle = [];
        const outer = [];
        const isolated = [];
        const connectedIds = new Set();
        if (Array.isArray(edges) && edges.length > 0) {{
          edges.forEach((e) => {{
            if (e && e.from != null) connectedIds.add(e.from);
            if (e && e.to != null) connectedIds.add(e.to);
          }});
        }}
        nodes.forEach((n) => {{
          if (!forceReset && Number.isFinite(n.x) && Number.isFinite(n.y)) return;
          if (connectedIds.size > 0 && !connectedIds.has(n.id) && n.node_type !== "report") {{
            isolated.push(n);
          }} else if (n.node_type === "report") {{
            n.x = 0;
            n.y = 0;
          }} else if (n.node_type === "tactic" || n.node_type === "advisory") {{
            inner.push(n);
          }} else if (n.node_type === "ttp" || n.node_type === "shared_ttp" || n.node_type === "shared_cve") {{
            middle.push(n);
          }} else {{
            outer.push(n);
          }}
        }});
        isolated.forEach((n, i) => {{
          n.x = 460 + i * 180;
          n.y = -210 + i * 75;
        }});
        const innerRadius = inner.length > 12 ? 230 : 210;
        inner.forEach((n, i) => {{
          const ang = (2 * Math.PI * i) / Math.max(1, inner.length) - Math.PI / 2;
          const jitter = ((i % 3) - 1) * 10;
          n.x = Math.round(Math.cos(ang) * (innerRadius + jitter));
          n.y = Math.round(Math.sin(ang) * (innerRadius + jitter));
        }});
        if (middle.length > 30) {{
          const half = Math.ceil(middle.length / 2);
          middle.forEach((n, i) => {{
            const isSecond = i >= half;
            const idx = isSecond ? i - half : i;
            const len = isSecond ? middle.length - half : half;
            const radius = isSecond ? 430 : 340;
            const ang = (2 * Math.PI * idx) / Math.max(1, len) + (isSecond ? Math.PI / Math.max(1, len) : 0);
            const jitter = ((i % 3) - 1) * 12;
            n.x = Math.round(Math.cos(ang) * (radius + jitter));
            n.y = Math.round(Math.sin(ang) * (radius + jitter));
          }});
        }} else {{
          middle.forEach((n, i) => {{
            const ang = (2 * Math.PI * i) / Math.max(1, middle.length) - Math.PI / 4;
            const jitter = ((i % 3) - 1) * 12;
            n.x = Math.round(Math.cos(ang) * (360 + jitter));
            n.y = Math.round(Math.sin(ang) * (360 + jitter));
          }});
        }}
        if (outer.length > 45) {{
          const ringCount = outer.length > 90 ? 3 : 2;
          const perRing = Math.ceil(outer.length / ringCount);
          const radii = [500, 610, 720];
          outer.forEach((n, i) => {{
            const rIdx = Math.min(ringCount - 1, Math.floor(i / perRing));
            const start = rIdx * perRing;
            const len = Math.min(perRing, outer.length - start);
            const pos = i - start;
            const ang = (2 * Math.PI * pos) / Math.max(1, len) + (rIdx * Math.PI) / Math.max(1, len * 2);
            const jitter = ((i % 3) - 1) * 16;
            n.x = Math.round(Math.cos(ang) * (radii[rIdx] + jitter));
            n.y = Math.round(Math.sin(ang) * (radii[rIdx] + jitter));
          }});
        }} else {{
          outer.forEach((n, i) => {{
            const ang = (2 * Math.PI * i) / Math.max(1, outer.length);
            const jitter = ((i % 3) - 1) * 16;
            n.x = Math.round(Math.cos(ang) * (510 + jitter));
            n.y = Math.round(Math.sin(ang) * (510 + jitter));
          }});
        }}
        return nodes;
      }}
      let nodesDSLive = null;
      let edgesDSLive = null;
      let network = null;
      let physicsEnabled = !prefersReduced;
      let activeType = "all";
      let searchTerm = "";
      let hashLabelsVisible = false;
      let userMovedCamera = false;
      let recenterTimer = null;

      function clearRecenterTimer() {{
        if (recenterTimer) {{
          clearTimeout(recenterTimer);
          recenterTimer = null;
        }}
      }}

      function getVisiblePads() {{
        const hudEl = document.querySelector(".hud-top");
        const topPad = hudEl ? Math.min(248, (hudEl.offsetTop || 14) + hudEl.offsetHeight + 56) : 144;
        const bottomPad = 64;
        return {{ topPad, bottomPad, yOff: Math.round((topPad - bottomPad) / 2) }};
      }}

      function fitVisible(duration = 320) {{
        if (!network || !nodesDSLive) return;
        const visibleIds = nodesDSLive.get({{ filter: (n) => !n.hidden }}).map((n) => n.id);
        const ids = visibleIds.length ? visibleIds : nodesDSLive.getIds();
        let minX = Infinity, maxX = -Infinity, minY = Infinity, maxY = -Infinity;
        let hasBounds = false;
        ids.forEach((id) => {{
          let bb = null;
          try {{
            bb = network.getBoundingBox(id);
          }} catch (_err) {{
            bb = null;
          }}
          if (bb && Number.isFinite(bb.left) && Number.isFinite(bb.right) && Number.isFinite(bb.top) && Number.isFinite(bb.bottom)) {{
            hasBounds = true;
            if (bb.left < minX) minX = bb.left;
            if (bb.right > maxX) maxX = bb.right;
            if (bb.top < minY) minY = bb.top;
            if (bb.bottom > maxY) maxY = bb.bottom;
          }} else {{
            const p = network.getPositions([id])[id];
            if (p && Number.isFinite(p.x) && Number.isFinite(p.y)) {{
              hasBounds = true;
              if (p.x < minX) minX = p.x;
              if (p.x > maxX) maxX = p.x;
              if (p.y < minY) minY = p.y;
              if (p.y > maxY) maxY = p.y;
            }}
          }}
        }});
        if (hasBounds) {{
          const {{ topPad, bottomPad, yOff }} = getVisiblePads();
          const drawerOpen = document.body.classList.contains("drawer-open");
          const visW = Math.max(240, container.clientWidth - (drawerOpen ? 344 : 0) - 56);
          const visH = Math.max(200, container.clientHeight - topPad - bottomPad);
          const spanX = Math.max(140, (maxX - minX) * 1.08);
          const spanY = Math.max(140, (maxY - minY) * 1.12);
          const scale = Math.max(0.15, Math.min(1.15, Math.min(visW / spanX, visH / spanY)));
          network.moveTo({{
            position: {{ x: (minX + maxX) / 2, y: (minY + maxY) / 2 }},
            scale,
            offset: {{ x: drawerOpen ? -172 : 0, y: yOff }},
            animation: duration > 0 ? {{ duration, easingFunction: "easeInOutQuad" }} : false,
          }});
          syncHashLabels(scale);
        }} else {{
          network.fit({{ animation: duration > 0 ? {{ duration, easingFunction: "easeInOutQuad" }} : false }});
        }}
      }}

      container.addEventListener("wheel", () => {{
        userMovedCamera = true;
        clearRecenterTimer();
      }}, {{ passive: true }});

      window.__ctiGraph = {{
        isPaused: () => !physicsEnabled,
        getPositions: () => (network ? network.getPositions() : {{}}),
        nodeCount: DATA.nodes.length,
        displayCap: DATA.display_cap || null,
      }};

      function syncHashLabels(scale) {{
        if (!nodesDSLive) return;
        const shouldShow = scale >= 0.95;
        if (shouldShow === hashLabelsVisible) return;
        hashLabelsVisible = shouldShow;
        const upd = DATA.nodes.filter((n) => n.hide_label_at_default).map((n) => ({{ id: n.id, label: shouldShow ? n.label : "" }}));
        if (upd.length) nodesDSLive.update(upd);
      }}

      function mountNetwork() {{
        clearRecenterTimer();
        if (network) {{
          network.destroy();
          network = null;
        }}
        userMovedCamera = false;
        hashLabelsVisible = false;
        const displayNodes = seedNodePositions(
          DATA.nodes.map((n) => (n.hide_label_at_default ? {{ ...n, label: "" }} : {{ ...n }})),
          DATA.edges || [],
          true
        );
        nodesDSLive = new vis.DataSet(displayNodes);
        edgesDSLive = new vis.DataSet(DATA.edges);
        network = new vis.Network(container, {{ nodes: nodesDSLive, edges: edgesDSLive }}, options);
        physicsEnabled = !prefersReduced;
        updatePhysicsBtn();

        network.on("dragStart", () => {{
          userMovedCamera = true;
          clearRecenterTimer();
        }});
        network.on("zoom", (params) => syncHashLabels(params.scale));
        network.on("click", (params) => {{
          userMovedCamera = true;
          clearRecenterTimer();
          if (params.nodes && params.nodes.length > 0) {{
            openInspector(params.nodes[0]);
          }} else {{
            closeInspector();
          }}
        }});
        network.once("stabilizationIterationsDone", function () {{
          fitVisible(0);
          clearRecenterTimer();
          recenterTimer = setTimeout(() => {{
            recenterTimer = null;
            if (!userMovedCamera) fitVisible(320);
          }}, 420);
          network.once("stabilized", function () {{
            if (!userMovedCamera) {{
              clearRecenterTimer();
              fitVisible(320);
            }}
          }});
          if (prefersReduced) {{
            physicsEnabled = false;
            network.setOptions({{ physics: false }});
          }}
          updatePhysicsBtn();
        }});
      }}

      function updatePhysicsBtn() {{
        const btn = document.getElementById("btn-physics");
        const label = physicsEnabled ? "Pause physics" : "Resume physics";
        btn.classList.toggle("active", physicsEnabled);
        btn.setAttribute("aria-pressed", physicsEnabled ? "true" : "false");
        btn.dataset.tip = label;
        btn.setAttribute("aria-label", label);
        btn.removeAttribute("title");
        btn.innerHTML = physicsEnabled
          ? '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M6 4h4v16H6zM14 4h4v16h-4z"/></svg>'
          : '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polygon points="6 4 20 12 6 20 6 4"/></svg>';
      }}
      mountNetwork();

      function applyFilters() {{
        if (!nodesDSLive || !edgesDSLive) return;
        const q = searchTerm.trim().toLowerCase();
        const updates = [];
        const visibleIds = new Set();
        for (const n of DATA.nodes) {{
          const typeOk = activeType === "all" || n.node_type === activeType;
          const hay = (n.id + " " + n.label + " " + n.title + " " + JSON.stringify(n.meta || {{}})).toLowerCase();
          const searchOk = !q || hay.includes(q);
          const hidden = !typeOk;
          if (!hidden) visibleIds.add(n.id);
          updates.push({{ id: n.id, hidden, opacity: searchOk ? 1.0 : 0.14 }});
        }}
        nodesDSLive.update(updates);
        const edgeUpdates = DATA.edges.map((e) => ({{
          id: e.id,
          hidden: !visibleIds.has(e.from) || !visibleIds.has(e.to),
        }}));
        edgesDSLive.update(edgeUpdates);
      }}

      // Render dynamic filter pills & legend
      const pillsEl = document.getElementById("filter-pills");
      const legendEl = document.getElementById("hud-legend");
      function makePill(type, label, color, count) {{
        const btn = document.createElement("button");
        btn.className = "pill-btn" + (type === activeType ? " active" : "");
        btn.type = "button";
        btn.dataset.type = type;
        btn.innerHTML = (color ? `<span class="pill-dot" style="background:${{color}}"></span>` : "") + `<span>${{esc(label)}}</span><span style="opacity:0.65">${{count}}</span>`;
        btn.addEventListener("click", () => {{
          activeType = type;
          pillsEl.querySelectorAll(".pill-btn").forEach((b) => b.classList.toggle("active", b.dataset.type === activeType));
          applyFilters();
          fitVisible(300);
        }});
        return btn;
      }}
      function esc(v) {{
        return String(v ?? "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
      }}

      pillsEl.appendChild(makePill("all", "All", "#14B8A6", DATA.nodes.length));
      DATA.types.forEach((t) => {{
        pillsEl.appendChild(makePill(t.type, t.label, t.color, t.count));
        const li = document.createElement("span");
        li.className = "legend-item";
        li.innerHTML = `<span class="pill-dot" style="background:${{t.color}}"></span><span>${{esc(t.label)}}</span><b>${{t.count}}</b>`;
        legendEl.appendChild(li);
      }});

      function openInspector(nodeId) {{
        const n = nodeById.get(nodeId);
        if (!n) return;
        const m = n.meta || {{}};
        const typeColor = (DATA.types.find((t) => t.type === n.node_type) || {{}}).color || "#14B8A6";
        const badge = document.getElementById("insp-badge");
        badge.textContent = m.entity_kind || n.category_label || n.node_type;
        badge.style.color = typeColor;
        badge.style.borderColor = typeColor + "66";
        badge.style.background = typeColor + "1F";
        document.getElementById("insp-title").textContent = m.title || n.label.replace(/\\n/g, " ");

        const body = document.getElementById("insp-body");
        const kvPairs = [];
        const skip = new Set(["title", "entity_kind", "id", "node_type", "category_label", "source_sentence", "rationale", "advisories"]);
        if (m.start_char != null && m.end_char != null) kvPairs.push(["Char Span", `[${{m.start_char}}:${{m.end_char}}]`]);
        Object.entries(m).forEach(([k, v]) => {{
          if (skip.has(k) || k === "start_char" || k === "end_char" || v === "" || v == null) return;
          const formatted = k === "verdict" ? String(v).replace(/_/g, " ").replace(/\\b\\w/g, (c) => c.toUpperCase()) : (Array.isArray(v) ? v.join(", ") : String(v));
          kvPairs.push([k.replace(/_/g, " "), formatted]);
        }});

        let html = "";
        if (kvPairs.length) {{
          html += '<div class="kv-grid">' + kvPairs.slice(0, 10).map(([k, v]) => `<div class="kv-box"><div class="kv-k">${{esc(k)}}</div><div class="kv-v">${{esc(v)}}</div></div>`).join("") + "</div>";
        }}
        if (m.rationale) {{
          html += `<div><div class="sect-lbl">Verification Rationale</div><div class="quote-box" style="border-left-color:${{typeColor}}">${{esc(m.rationale)}}</div></div>`;
        }}
        if (m.source_sentence) {{
          html += `<div><div class="sect-lbl">Exact Grounded Source Quote</div><div class="quote-box">${{esc(m.source_sentence)}}</div></div>`;
        }}
        const observedIds = new Set();
        if (Array.isArray(m.advisories) && m.advisories.length) {{
          m.advisories.forEach((a) => observedIds.add("adv::" + a));
          html += `<div><div class="sect-lbl">Observed In (${{m.advisories.length}})</div><div class="nbr-list">` +
            m.advisories.map((a) => {{
              const targetId = "adv::" + a;
              return nodeById.has(targetId)
                ? `<button type="button" class="nbr-item" data-jump="${{esc(targetId)}}"><span class="nbr-name">${{esc(a)}}</span><span class="nbr-rel">advisory</span></button>`
                : `<div class="nbr-item"><span class="nbr-name">${{esc(a)}}</span></div>`;
            }}).join("") + `</div></div>`;
        }}

        const connectedEdges = DATA.edges.filter((e) => {{
          if (e.from !== nodeId && e.to !== nodeId) return false;
          const otherId = e.from === nodeId ? e.to : e.from;
          return !observedIds.has(otherId);
        }});
        if (connectedEdges.length) {{
          html += `<div><div class="sect-lbl">Connected Entities (${{connectedEdges.length}})</div><div class="nbr-list">` +
            connectedEdges.slice(0, 24).map((e) => {{
              const otherId = e.from === nodeId ? e.to : e.from;
              const other = nodeById.get(otherId);
              const label = other ? (other.meta?.title || other.label.replace(/\\n/g, " ")) : otherId;
              return `<button type="button" class="nbr-item" data-jump="${{esc(otherId)}}"><span class="nbr-name">${{esc(label)}}</span><span class="nbr-rel">${{esc(e.relation || "link")}}</span></button>`;
            }}).join("") + `</div></div>`;
        }}
        body.innerHTML = html;
        body.querySelectorAll("[data-jump]").forEach((btn) => {{
          btn.addEventListener("click", () => {{
            const tid = btn.getAttribute("data-jump");
            if (nodeById.has(tid)) {{
              network.selectNodes([tid]);
              network.focus(tid, {{ scale: 1.15, animation: {{ duration: 360, easingFunction: "easeInOutQuad" }} }});
              openInspector(tid);
            }}
          }});
        }});
        document.body.classList.add("drawer-open");
      }}

      function closeInspector() {{
        document.body.classList.remove("drawer-open");
        if (network) network.unselectAll();
      }}

      document.getElementById("insp-close").addEventListener("click", closeInspector);
      document.getElementById("graph-search").addEventListener("input", (e) => {{
        searchTerm = e.target.value;
        applyFilters();
      }});
      document.getElementById("graph-search").addEventListener("keydown", (e) => {{
        if (e.key === "Enter" && searchTerm.trim() && network) {{
          const q = searchTerm.trim().toLowerCase();
          const hit = DATA.nodes.find((n) => (n.label + " " + JSON.stringify(n.meta || {{}})).toLowerCase().includes(q));
          if (hit) {{
            userMovedCamera = true;
            clearRecenterTimer();
            network.selectNodes([hit.id]);
            network.focus(hit.id, {{ scale: 1.2, animation: {{ duration: 360 }} }});
            openInspector(hit.id);
          }}
        }}
      }});
      document.getElementById("btn-zoom-in").addEventListener("click", () => {{
        if (!network) return;
        userMovedCamera = true;
        clearRecenterTimer();
        network.moveTo({{ scale: network.getScale() * 1.28, animation: {{ duration: 180 }} }});
      }});
      document.getElementById("btn-zoom-out").addEventListener("click", () => {{
        if (!network) return;
        userMovedCamera = true;
        clearRecenterTimer();
        network.moveTo({{ scale: network.getScale() / 1.28, animation: {{ duration: 180 }} }});
      }});
      document.getElementById("btn-fit").addEventListener("click", () => {{
        if (!network) return;
        userMovedCamera = true;
        clearRecenterTimer();
        fitVisible(320);
      }});
      document.getElementById("btn-physics").addEventListener("click", () => {{
        if (!network) return;
        physicsEnabled = !physicsEnabled;
        network.setOptions({{ physics: physicsEnabled }});
        updatePhysicsBtn();
      }});
      document.getElementById("btn-reset").addEventListener("click", () => {{
        activeType = "all";
        searchTerm = "";
        document.getElementById("graph-search").value = "";
        pillsEl.querySelectorAll(".pill-btn").forEach((b) => b.classList.toggle("active", b.dataset.type === "all"));
        closeInspector();
        mountNetwork();
      }});
      document.addEventListener("keydown", (e) => {{
        if (e.key === "Escape") closeInspector();
        if ((e.key === "f" || e.key === "F") && document.activeElement.tagName !== "INPUT") {{
          userMovedCamera = true;
          clearRecenterTimer();
          fitVisible(300);
        }}
      }});
      window.addEventListener("resize", () => network && network.redraw());
    }})();
  </script>
</body>
</html>
"""
    if output_path is not None:
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(html_str, encoding="utf-8")
    return html_str


def export_benchmark_chart(eval_summary: Dict[str, Any], output_path: str | Path) -> Path:
    agg = eval_summary["aggregate"]
    b1 = agg["B1_Regex_Only"]
    hyb = agg.get("Mode_C_ATTACK_BERT", agg.get("Mode_C_Fast_TFIDF", agg["Proposed_Hybrid"]))
    hyb_label = "CTI-Verify v4.1 (ATTACK-BERT)" if "Mode_C_ATTACK_BERT" in agg else "CTI-Verify v4.1"
    cmp_m = agg["comparison"]
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13.4, 5.3), dpi=160)
    labels = ["IoC\nPrecision", "IoC\nRecall", "IoC\nF1", "TTP Strict\nMacro-F1", "TTP Parent\nMacro-F1", "Evidence\nGrounding"]
    b1_vals = [
        b1["ioc_precision"] * 100, b1["ioc_recall"] * 100, b1["ioc_f1"] * 100,
        b1["ttp_macro_f1"] * 100, b1.get("parent_ttp_macro_f1", b1["ttp_macro_f1"]) * 100,
        b1["avg_evidence_grounding_rate_pct"],
    ]
    hyb_vals = [
        hyb["ioc_precision"] * 100, hyb["ioc_recall"] * 100, hyb["ioc_f1"] * 100,
        hyb["ttp_macro_f1"] * 100, hyb.get("parent_ttp_macro_f1", hyb["ttp_macro_f1"]) * 100,
        hyb["avg_evidence_grounding_rate_pct"],
    ]
    x = list(range(len(labels)))
    w = 0.36
    bars1 = ax1.bar([i - w / 2 for i in x], b1_vals, width=w, color="#94a3b8", label="B1: Regex-Only")
    bars2 = ax1.bar([i + w / 2 for i in x], hyb_vals, width=w, color="#0d9488", label=hyb_label)
    ax1.set_xticks(x); ax1.set_xticklabels(labels, fontsize=9); ax1.set_ylim(0, 114)
    ax1.set_ylabel("Score (%)"); ax1.set_title("Extraction, Mapping & Grounding Quality", fontweight="bold", color="#0f2942")
    ax1.grid(axis="y", linestyle="--", alpha=0.35); ax1.set_axisbelow(True); ax1.legend(frameon=False, loc="upper left", fontsize=8.5)
    for b in bars1: ax1.text(b.get_x() + b.get_width() / 2, b.get_height() + 1.6, f"{b.get_height():.1f}", ha="center", fontsize=7)
    for b in bars2: ax1.text(b.get_x() + b.get_width() / 2, b.get_height() + 1.6, f"{b.get_height():.1f}", ha="center", fontsize=7, fontweight="bold", color="#0f766e")

    err_labels = ["Unsupported-IoC\nFalse Positives", "STIX 2.1 Schema\nError Rate (%)"]
    b1_errs = [b1["ioc_fp"], b1["avg_schema_error_rate_pct"]]
    hyb_errs = [hyb["ioc_fp"], hyb["avg_schema_error_rate_pct"]]
    eb1 = ax2.bar([0 - w / 2, 1 - w / 2], b1_errs, width=w, color="#f59e0b", label="B1: Regex-Only")
    eb2 = ax2.bar([0 + w / 2, 1 + w / 2], hyb_errs, width=w, color="#15803d", label="CTI-Verify v4.1")
    ax2.set_xticks([0, 1]); ax2.set_xticklabels(err_labels, fontsize=9.5)
    ax2.set_ylim(0, max(max(b1_errs), 20) * 1.24)
    ax2.set_ylabel("Count / Error Rate (%)"); ax2.set_title("False Positives & Schema Errors (Lower = Better)", fontweight="bold", color="#0f2942")
    ax2.grid(axis="y", linestyle="--", alpha=0.35); ax2.set_axisbelow(True); ax2.legend(frameon=False, loc="upper left", fontsize=8.5)
    for b in eb1: ax2.text(b.get_x() + b.get_width() / 2, b.get_height() + 2.0, f"{b.get_height():.1f}", ha="center", fontsize=8)
    for b in eb2: ax2.text(b.get_x() + b.get_width() / 2, b.get_height() + 2.0, f"{b.get_height():.1f}", ha="center", fontsize=8, fontweight="bold", color="#166534")

    fig.suptitle(
        f"CTI-Verify v4.1 RO3 Benchmark ({eval_summary.get('advisory_count', 0)} CISA Advisories)  |  "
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
    ab = agg.get("Mode_C_ATTACK_BERT")
    pr_curves = eval_summary.get("pr_curves", {})
    out = Path(output_path); out.parent.mkdir(parents=True, exist_ok=True)

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(14.2, 5.5), dpi=160)
    metrics = ["IoC\nPrecision", "TTP\nPrecision", "TTP\nRecall", "TTP Strict\nMacro-F1", "TTP Parent\nMacro-F1"]
    x = list(range(len(metrics)))
    series = [
        ("B1: Regex-Only", "#94a3b8", [b1["ioc_precision"] * 100, b1["ttp_precision"] * 100, b1["ttp_recall"] * 100, b1["ttp_macro_f1"] * 100, b1.get("parent_ttp_macro_f1", b1["ttp_macro_f1"]) * 100]),
        ("TF-IDF", "#0d9488", [tfidf["ioc_precision"] * 100, tfidf["ttp_precision"] * 100, tfidf["ttp_recall"] * 100, tfidf["ttp_macro_f1"] * 100, tfidf.get("parent_ttp_macro_f1", tfidf["ttp_macro_f1"]) * 100]),
    ]
    if minilm is not None:
        series.append(("MiniLM", "#4f46e5", [minilm["ioc_precision"] * 100, minilm["ttp_precision"] * 100, minilm["ttp_recall"] * 100, minilm["ttp_macro_f1"] * 100, minilm.get("parent_ttp_macro_f1", minilm["ttp_macro_f1"]) * 100]))
    if ab is not None:
        series.append(("ATTACK-BERT", "#ea580c", [ab["ioc_precision"] * 100, ab["ttp_precision"] * 100, ab["ttp_recall"] * 100, ab["ttp_macro_f1"] * 100, ab.get("parent_ttp_macro_f1", ab["ttp_macro_f1"]) * 100]))
    w = 0.80 / len(series)
    for si, (label, color, vals) in enumerate(series):
        offset = (si - (len(series) - 1) / 2) * w
        bars = ax1.bar([i + offset for i in x], vals, width=w, color=color, label=label)
        for b in bars: ax1.text(b.get_x() + b.get_width() / 2, b.get_height() + 1.4, f"{b.get_height():.1f}", ha="center", fontsize=6.0)
    ax1.set_xticks(x); ax1.set_xticklabels(metrics, fontsize=9); ax1.set_ylim(0, 114)
    ax1.set_ylabel("Score (%)"); ax1.set_title("Domain-Model Progression (Standard CISA)", fontweight="bold", color="#0f2942")
    ax1.grid(axis="y", linestyle="--", alpha=0.35); ax1.set_axisbelow(True); ax1.legend(frameon=False, fontsize=8, loc="lower left")

    pr_source = eval_summary.get("blind_pr_curves") or pr_curves
    pr_title = "Blind-Prose PR Curve (Zero IDs / Tables)" if eval_summary.get("blind_pr_curves") else "Threshold-Sweep Precision–Recall Curve (TTPs)"
    for key, label, color, style in [
        ("tfidf", "TF-IDF", "#0d9488", "o-"),
        ("minilm", "MiniLM", "#4f46e5", "s--"),
        ("attack_bert", "ATTACK-BERT + Proc-Graph", "#ea580c", "^-"),
    ]:
        pts = pr_source.get(key) or []
        if not pts: continue
        ax2.plot([p["recall"] * 100 for p in pts], [p["precision"] * 100 for p in pts], style, color=color, linewidth=2.1, markersize=5.5, label=label)
    ax2.set_xlabel("Enterprise ATT&CK Recall (%)"); ax2.set_ylabel("Enterprise ATT&CK Precision (%)")
    ax2.set_xlim(0, 105); ax2.set_ylim(0, 105)
    ax2.set_title(pr_title, fontweight="bold", color="#0f2942")
    ax2.grid(True, linestyle="--", alpha=0.35); ax2.legend(frameon=False, fontsize=8.5, loc="upper right")

    fig.suptitle(f"CTI-Verify v4.1 Domain-Encoder Ablation ({eval_summary.get('advisory_count', 0)} CISA Advisories)", fontsize=12.5, fontweight="bold", color="#0f2942", y=0.99)
    plt.tight_layout(rect=[0, 0, 1, 0.94]); fig.savefig(out, dpi=160); plt.close(fig)
    return out


def export_blind_vs_standard_chart(eval_summary: Dict[str, Any], output_path: str | Path) -> Path:
    """Export 2-panel Standard vs. Blind-Prose progression (Strict & Parent Macro-F1)."""
    std = eval_summary["aggregate"]
    blind = eval_summary.get("blind_benchmark", {}).get("aggregate", {})
    out = Path(output_path); out.parent.mkdir(parents=True, exist_ok=True)

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(14.6, 5.5), dpi=160)

    # Panel 1: Standard (with explicit CISA IDs & tables)
    std_order = [
        ("B1_Regex_Only", "B1\nRegex"),
        ("B2_ZeroShot_Nemotron_16k", "B2\n16k"),
        ("B2_ZeroShot_Nemotron_FullContext", "B2 Full\n120k"),
        ("Mode_C_Fast_TFIDF", "TF-IDF\nFast"),
        ("Mode_C_Semantic_MiniLM", "MiniLM\nBi-Enc"),
        ("Mode_C_ATTACK_BERT", "ATTACK-\nBERT"),
        ("Mode_D_Hybrid_Nemotron", "Mode D\nHybrid"),
    ]
    std_items = [(label, std[k]) for k, label in std_order if k in std]
    sx = list(range(len(std_items)))
    sw = 0.25
    for mi, (mkey, mlabel, clr) in enumerate([
        ("ttp_precision", "Precision", "#38bdf8"),
        ("ttp_macro_f1", "Strict Macro-F1", "#0d9488"),
        ("parent_ttp_macro_f1", "Parent Macro-F1", "#0f2942"),
    ]):
        vals = [it[1].get(mkey, it[1]["ttp_macro_f1"]) * 100 for it in std_items]
        bars = ax1.bar([i + (mi - 1) * sw for i in sx], vals, width=sw, label=mlabel, color=clr)
        for b in bars: ax1.text(b.get_x() + b.get_width() / 2, b.get_height() + 1.2, f"{b.get_height():.1f}", ha="center", fontsize=5.5)
    ax1.set_xticks(sx); ax1.set_xticklabels([it[0] for it in std_items], fontsize=7.8)
    ax1.set_ylim(0, 114); ax1.set_ylabel("ATT&CK Score (%)")
    ax1.set_title("Standard CISA Advisories (With IDs)", fontweight="bold", color="#0f2942")
    ax1.grid(axis="y", linestyle="--", alpha=0.35); ax1.set_axisbelow(True); ax1.legend(frameon=False, fontsize=8, loc="upper left")

    # Panel 2: Blind-Prose (ALL ATT&CK IDs & summary tables stripped)
    bl_order = [
        ("B1_Blind_Regex", "B1\nBlind"),
        ("B2_Blind_ZeroShot_Nemotron_16k", "B2\n16k"),
        ("B2_Blind_ZeroShot_Nemotron_FullContext", "B2 Full\n120k"),
        ("Mode_C_Fast_TFIDF_Blind", "TF-IDF\nBlind"),
        ("Mode_C_Semantic_MiniLM_Blind", "MiniLM\nBlind"),
        ("Mode_C_ATTACK_BERT_Blind", "ATTACK-\nBERT"),
        ("Mode_C_SecureBERT2_Rerank_Blind", "SecBERT2\nRerank"),
        ("Mode_D_Hybrid_Nemotron_Blind", "Mode D\nHybrid"),
    ]
    bl_items = [(label, blind[k]) for k, label in bl_order if k in blind]
    if bl_items:
        bx = list(range(len(bl_items)))
        for mi, (mkey, mlabel, clr) in enumerate([
            ("ttp_precision", "Precision", "#38bdf8"),
            ("ttp_macro_f1", "Strict Macro-F1", "#ea580c"),
            ("parent_ttp_macro_f1", "Parent Macro-F1", "#4f46e5"),
        ]):
            vals = [it[1].get(mkey, it[1]["ttp_macro_f1"]) * 100 for it in bl_items]
            bars = ax2.bar([i + (mi - 1) * sw for i in bx], vals, width=sw, label=mlabel, color=clr)
            for b in bars: ax2.text(b.get_x() + b.get_width() / 2, b.get_height() + 1.2, f"{b.get_height():.1f}", ha="center", fontsize=5.5)
        ax2.set_xticks(bx); ax2.set_xticklabels([it[0] for it in bl_items], fontsize=7.5)
        ax2.set_ylim(0, max(65, max(max(it[1].get("parent_ttp_macro_f1", 0), it[1]["ttp_precision"]) * 100 for it in bl_items) * 1.28))
        ax2.set_ylabel("ATT&CK Score (%)")
        ax2.set_title("Blind-Prose Benchmark (ZERO ATT&CK IDs / Tables)", fontweight="bold", color="#b91c1c")
        ax2.grid(axis="y", linestyle="--", alpha=0.35); ax2.set_axisbelow(True); ax2.legend(frameon=False, fontsize=8, loc="upper left")
    else:
        ax2.text(0.5, 0.5, "Run `cti-verify eval --ablation --blind`", ha="center", va="center", transform=ax2.transAxes)

    fig.suptitle(
        f"CTI-Verify v4.2 Head-to-Head: B1 vs. B2 Nemotron vs. Mode C vs. Mode D ({eval_summary.get('advisory_count', 0)} CISA Advisories)",
        fontsize=12.0, fontweight="bold", color="#0f2942", y=0.99,
    )
    plt.tight_layout(rect=[0, 0, 1, 0.94]); fig.savefig(out, dpi=160); plt.close(fig)
    return out


def _esc(val: Any) -> str:
    return (
        str(val)
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
    )


def export_executive_scorecard(
    eval_summary: Dict[str, Any],
    output_path: str | Path,
    corr_summary: Optional[Dict[str, Any]] = None,
    stress_summary: Optional[Dict[str, Any]] = None,
    audit_dir: Optional[str | Path] = None,
    holdout_summary: Optional[Dict[str, Any]] = None,
) -> Path:
    """Generate a single self-contained dark-SOC `executive_scorecard.html` dashboard."""
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    base_dir = out.parent

    if corr_summary is None:
        cp = base_dir / "campaign_correlation" / "correlation_summary.json"
        if cp.exists():
            try:
                corr_summary = json.loads(cp.read_text(encoding="utf-8"))
            except Exception:
                corr_summary = None
    if stress_summary is None:
        sp = base_dir / "stress_test_summary.json"
        if sp.exists():
            try:
                stress_summary = json.loads(sp.read_text(encoding="utf-8"))
            except Exception:
                stress_summary = None
    if holdout_summary is None:
        hp = base_dir / "holdout_evaluation.json"
        if hp.exists():
            try:
                holdout_summary = json.loads(hp.read_text(encoding="utf-8"))
            except Exception:
                holdout_summary = None

    adir = Path(audit_dir) if audit_dir else (base_dir / "audit_logs")
    stix_ok = yara_ok = sigma_ok = audit_count = 0
    if adir.exists():
        for ap in sorted(adir.glob("*_audit.json")):
            try:
                ad = json.loads(ap.read_text(encoding="utf-8"))
                audit_count += 1
                if ad.get("counts", {}).get("stix_schema_errors", 1) == 0:
                    stix_ok += 1
                if ad.get("yara_x_compiled"):
                    yara_ok += 1
                if ad.get("sigma_compiled"):
                    sigma_ok += 1
            except Exception as exc:
                logger.debug("Skipping unreadable audit file %s: %s", ap, exc)

    agg = eval_summary.get("aggregate", {})
    blind = eval_summary.get("blind_benchmark", {}).get("aggregate", {})
    tax = eval_summary.get("ioc_fp_taxonomy", {})
    std_ref = agg.get("Mode_C_ATTACK_BERT") or agg.get("Mode_C_Fast_TFIDF") or agg.get("Proposed_Hybrid", {})
    adv_n = eval_summary.get("advisory_count", 0)
    gen_ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    # Build progression rows
    def _rows_html(section: Dict[str, Any], order: List[Tuple[str, str]]) -> str:
        buf = []
        for key, label in order:
            if key not in section:
                continue
            s = section[key]
            buf.append(
                f"<tr><td><strong>{_esc(label)}</strong></td>"
                f"<td class='num'>{s['ttp_precision']*100:.1f}%</td>"
                f"<td class='num'>{s['ttp_recall']*100:.1f}%</td>"
                f"<td class='num accent'>{s['ttp_macro_f1']*100:.1f}%</td>"
                f"<td class='num hi'>{s.get('parent_ttp_macro_f1', s['ttp_macro_f1'])*100:.1f}%</td>"
                f"<td class='num'>{s['avg_evidence_grounding_rate_pct']:.1f}%</td>"
                f"<td class='num'>{s['avg_runtime_seconds']:.2f}s</td></tr>"
            )
        return "\n".join(buf)

    std_rows = _rows_html(agg, [
        ("B1_Regex_Only", "B1 Regex-Only"),
        ("B2_ZeroShot_Nemotron_16k", "B2 Zero-Shot Nemotron (16k cap)"),
        ("B2_ZeroShot_Nemotron_FullContext", "B2 Zero-Shot Nemotron (Full 120k)"),
        ("Mode_C_Fast_TFIDF", "Mode C-Fast (BM25 + TF-IDF)"),
        ("Mode_C_Semantic_MiniLM", "Mode C-Semantic (MiniLM)"),
        ("Mode_C_ATTACK_BERT", "Mode C-Domain (ATTACK-BERT + Proc-Graph)"),
        ("Mode_D_Hybrid_Nemotron", "Mode D Hybrid + Nemotron (Anti-Hallucination)"),
    ])
    bl_rows = _rows_html(blind, [
        ("B1_Blind_Regex", "B1 Blind Regex (IDs stripped)"),
        ("B2_Blind_ZeroShot_Nemotron_16k", "B2 Blind Nemotron (16k cap)"),
        ("B2_Blind_ZeroShot_Nemotron_FullContext", "B2 Blind Nemotron (Full 120k)"),
        ("Mode_C_Fast_TFIDF_Blind", "TF-IDF Blind"),
        ("Mode_C_Semantic_MiniLM_Blind", "MiniLM Blind"),
        ("Mode_C_ATTACK_BERT_Blind", "ATTACK-BERT + Margin Gate Blind"),
        ("Mode_C_SecureBERT2_Rerank_Blind", "ATTACK-BERT + SecureBERT 2.0 Rerank"),
        ("Mode_D_Hybrid_Nemotron_Blind", "Mode D Hybrid + Nemotron Blind"),
    ])

    all_stats = {
        **eval_summary.get("statistical_tests", {}),
        **eval_summary.get("blind_benchmark", {}).get("statistical_tests", {}),
    }
    sig_yes = "<span class='pill ok'>YES</span>"
    sig_no = "<span class='pill warn'>NO</span>"
    stat_rows = "\n".join(
        f"<tr><td><code>{_esc(k)}</code></td>"
        f"<td class='num'>{v['mean_diff']:+.4f}</td>"
        f"<td class='num'>[{v['ci95_low']:+.4f}, {v['ci95_high']:+.4f}]</td>"
        f"<td class='num'>{v['p_value']:.5f}</td>"
        f"<td class='num'>{sig_yes if v['significant_p05'] else sig_no}</td></tr>"
        for k, v in all_stats.items()
    )

    # IoC FP Taxonomy bar
    tp_n = tax.get("ioc_tp", std_ref.get("ioc_tp", 0))
    c_n = tax.get("unlisted_narrative_cves_count", 0)
    h_n = tax.get("unlisted_narrative_hashes_count", 0)
    r_n = tax.get("true_residual_noise_fps_count", std_ref.get("ioc_fp", 0))
    tot_pred = max(1, tp_n + c_n + h_n + r_n)

    # Per-advisory table
    per_rows = []
    for row in eval_summary.get("per_advisory", []):
        bp = row.get("blind_prose", {})
        b_ab = bp.get("Mode_C_ATTACK_BERT_Blind", {})
        b_rr = bp.get("Mode_C_SecureBERT2_Rerank_Blind", {})
        hyb_i = row.get("Mode_C_Fast_TFIDF", {}).get("ioc", {})
        per_rows.append(
            f"<tr><td><strong>{_esc(row['advisory'])}</strong></td>"
            f"<td class='num'>{row.get('gt_ioc_count', 0)}</td>"
            f"<td class='num'>{hyb_i.get('tp', 0)}</td>"
            f"<td class='num'>{row.get('benign_iocs_filtered', 0)}</td>"
            f"<td class='num'>{row.get('lolrmm_dual_use_recovered', 0)}</td>"
            f"<td class='num'>{row.get('gt_enterprise_ttp_count', 0)}</td>"
            f"<td class='num accent'>{b_ab.get('f1', 0)*100:.1f}%</td>"
            f"<td class='num hi'>{b_ab.get('parent_f1', 0)*100:.1f}%</td>"
            f"<td class='num'>{b_rr.get('parent_f1', 0)*100:.1f}%</td></tr>"
        )

    corr_html = "<p class='muted'>Run <code>cti-verify correlate</code> to populate.</p>"
    if corr_summary:
        corr_html = (
            f"<div class='mini-grid'>"
            f"<div><span class='lbl'>Advisories</span><span class='val'>{corr_summary.get('advisory_count', 0)}</span></div>"
            f"<div><span class='lbl'>Shared CVEs</span><span class='val'>{corr_summary.get('shared_cve_count', 0)}</span></div>"
            f"<div><span class='lbl'>Shared TTPs</span><span class='val'>{corr_summary.get('shared_ttp_count', 0)}</span></div>"
            f"<div><span class='lbl'>Shared IoCs</span><span class='val'>{corr_summary.get('shared_ioc_count', 0)}</span></div>"
            f"</div>"
        )

    stress_html = "<p class='muted'>Run <code>cti-verify stress-test</code> to populate.</p>"
    if stress_summary:
        sb1 = stress_summary["aggregate"]["B1_Regex_Only"]
        sh = stress_summary["aggregate"]["CTI_Verify"]
        stress_html = (
            f"<div class='mini-grid'>"
            f"<div><span class='lbl'>FP Injection (v4.1 vs B1)</span><span class='val ok'>{sh['avg_fp_injection_rate_pct']:.1f}% <small>({sb1['avg_fp_injection_rate_pct']:.1f}%)</small></span></div>"
            f"<div><span class='lbl'>TP Preservation</span><span class='val ok'>{sh['avg_tp_preservation_pct']:.1f}%</span></div>"
            f"<div><span class='lbl'>STIX Rejection</span><span class='val ok'>{sh['avg_schema_rejection_rate_pct']:.1f}%</span></div>"
            f"<div><span class='lbl'>Final STIX Err</span><span class='val ok'>{sh['avg_final_stix_error_rate_pct']:.1f}%</span></div>"
            f"</div>"
        )

    holdout_html = "<p class='muted'>Run <code>cti-verify eval --holdout</code> to populate.</p>"
    if holdout_summary:
        h_std = holdout_summary.get("cisa_holdout", {}).get("standard", {})
        h_bl = holdout_summary.get("cisa_holdout", {}).get("blind", {})
        h_nc = holdout_summary.get("non_cisa_holdout", [])
        h_rows = []
        for k, lbl in [
            ("B1_Regex_Only", "B1 Regex-Only"),
            ("B2_ZeroShot_Nemotron_FullContext", "B2 Full-Context (120k)"),
            ("Mode_C_Fast_TFIDF", "Mode C-Fast (TF-IDF)"),
            ("Mode_C_Semantic_MiniLM", "Mode C-Semantic (MiniLM)"),
            ("Mode_C_ATTACK_BERT", "Mode C-Domain (ATTACK-BERT)"),
        ]:
            if k not in h_std: continue
            s = h_std[k]
            h_rows.append(
                f"<tr><td><strong>{_esc(lbl)}</strong></td>"
                f"<td class='num'>{s['ioc_precision']*100:.1f}%</td>"
                f"<td class='num'>{s['ioc_f1']*100:.1f}%</td>"
                f"<td class='num accent'>{s['ttp_macro_f1']*100:.1f}%</td>"
                f"<td class='num hi'>{s.get('parent_ttp_macro_f1', 0)*100:.1f}%</td>"
                f"<td class='num'>{s['avg_schema_error_rate_pct']:.1f}%</td>"
                f"<td class='num'>{s['avg_evidence_grounding_rate_pct']:.1f}%</td></tr>"
            )
        nc_rows = "\n".join(
            f"<tr><td><strong>{_esc(r['doc_id'])}</strong></td><td>{_esc(r.get('agency', 'External'))}</td>"
            f"<td class='num'>{r['verified_iocs']}</td><td class='num'>{r['filtered_benign']}</td>"
            f"<td class='num'>{r['verified_ttps']}</td>"
            f"<td class='num'><span class='pill ok'>{'PASS' if r['all_gates_ok'] else 'FAIL'}</span></td>"
            f"<td class='num'>{r['grounding_pct']:.1f}%</td></tr>"
            for r in h_nc
        )
        h_bl_note = ""
        if "Mode_C_ATTACK_BERT_Blind" in h_bl:
            ab_b = h_bl["Mode_C_ATTACK_BERT_Blind"]
            rr_b = h_bl.get("Mode_C_SecureBERT2_Rerank_Blind", {})
            h_bl_note = (
                f"<p class='muted' style='margin-top:8px'>Unseen Blind-Prose (0 anchors, auto-regime): "
                f"ATTACK-BERT Strict <strong>{ab_b['ttp_macro_f1']*100:.1f}%</strong> / Parent <strong>{ab_b['parent_ttp_macro_f1']*100:.1f}%</strong>"
                + (f" &bull; SecureBERT 2.0 Rerank Strict <strong>{rr_b['ttp_macro_f1']*100:.1f}%</strong> / Parent <strong>{rr_b['parent_ttp_macro_f1']*100:.1f}%</strong>" if rr_b else "")
                + "</p>"
            )
        holdout_html = (
            f"<div class='grid2'>"
            f"<div><h3 style='margin:0 0 8px;font-size:0.88rem;color:#94A3B8'>Unseen Paired CISA Holdout ({holdout_summary.get('cisa_holdout_count', 0)} advisories, ZERO tuning)</h3>"
            f"<table><thead><tr><th>System</th><th class='num'>IoC P</th><th class='num'>IoC F1</th><th class='num'>Strict F1</th><th class='num'>Parent F1</th><th class='num'>STIX Err</th><th class='num'>Ground.</th></tr></thead>"
            f"<tbody>{''.join(h_rows)}</tbody></table>{h_bl_note}</div>"
            f"<div><h3 style='margin:0 0 8px;font-size:0.88rem;color:#94A3B8'>Non-CISA Cross-Agency Reports ({len(h_nc)} reports)</h3>"
            f"<table><thead><tr><th>Report</th><th>Agency</th><th class='num'>IoCs</th><th class='num'>Filt.</th><th class='num'>TTPs</th><th class='num'>3 Gates</th><th class='num'>Ground.</th></tr></thead>"
            f"<tbody>{nc_rows}</tbody></table></div>"
            f"</div>"
        )

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>CTI-Verify v4.5 — Executive SOC Scorecard</title>
<style>
  :root {{
    --bg: #0B1220; --surface: #111C2E; --border: #1E293B; --text: #E2E8F0;
    --muted: #94A3B8; --teal: #14B8A6; --sky: #38BDF8; --indigo: #818CF8;
    --orange: #F97316; --amber: #F59E0B; --green: #22C55E; --red: #EF4444;
  }}
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif; background: var(--bg); color: var(--text); padding: 24px 28px 48px; line-height: 1.45; }}
  header {{ display: flex; justify-content: space-between; align-items: flex-end; border-bottom: 1px solid var(--border); padding-bottom: 16px; margin-bottom: 22px; flex-wrap: wrap; gap: 12px; }}
  h1 {{ margin: 0; font-size: 1.65rem; letter-spacing: -0.02em; }}
  h1 span {{ color: var(--teal); }}
  .sub {{ color: var(--muted); font-size: 0.88rem; margin-top: 4px; }}
  .badge {{ background: rgba(20,184,166,0.14); color: #5EEAD4; border: 1px solid rgba(20,184,166,0.35); padding: 6px 12px; border-radius: 999px; font-size: 0.78rem; font-weight: 600; }}
  .kpi-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(175px, 1fr)); gap: 12px; margin-bottom: 20px; }}
  .kpi {{ background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 14px 16px; }}
  .kpi .k {{ font-size: 0.75rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.04em; }}
  .kpi .v {{ font-size: 1.55rem; font-weight: 700; margin-top: 4px; }}
  .kpi .d {{ font-size: 0.76rem; color: var(--teal); margin-top: 2px; }}
  .grid2 {{ display: grid; grid-template-columns: 1fr 1fr; gap: 16px; margin-bottom: 16px; }}
  @media (max-width: 980px) {{ .grid2 {{ grid-template-columns: 1fr; }} }}
  .card {{ background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 16px 18px; margin-bottom: 16px; }}
  .card h2 {{ margin: 0 0 12px; font-size: 1.02rem; color: #F8FAFC; display: flex; justify-content: space-between; align-items: center; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 0.82rem; }}
  th, td {{ padding: 8px 9px; border-bottom: 1px solid var(--border); text-align: left; }}
  th {{ color: var(--muted); font-weight: 600; font-size: 0.75rem; text-transform: uppercase; }}
  td.num, th.num {{ text-align: right; font-variant-numeric: tabular-nums; }}
  td.accent {{ color: #5EEAD4; font-weight: 600; }}
  td.hi {{ color: #A5B4FC; font-weight: 600; }}
  .pill {{ padding: 2px 7px; border-radius: 999px; font-size: 0.7rem; font-weight: 700; }}
  .pill.ok {{ background: rgba(34,197,94,0.16); color: #86EFAC; }}
  .pill.warn {{ background: rgba(245,158,11,0.16); color: #FCD34D; }}
  .bar {{ display: flex; height: 22px; border-radius: 8px; overflow: hidden; margin: 10px 0 12px; border: 1px solid var(--border); }}
  .seg {{ height: 100%; }}
  .legend {{ display: flex; flex-wrap: wrap; gap: 14px; font-size: 0.79rem; color: var(--muted); }}
  .legend i {{ display: inline-block; width: 10px; height: 10px; border-radius: 2px; margin-right: 5px; vertical-align: middle; }}
  .mini-grid {{ display: grid; grid-template-columns: repeat(2, 1fr); gap: 10px; }}
  .mini-grid > div {{ background: #0F172A; border: 1px solid var(--border); border-radius: 8px; padding: 10px 12px; }}
  .mini-grid .lbl {{ display: block; font-size: 0.74rem; color: var(--muted); }}
  .mini-grid .val {{ display: block; font-size: 1.25rem; font-weight: 700; margin-top: 2px; }}
  .mini-grid .val.ok {{ color: #4ADE80; }}
  .mini-grid small {{ font-size: 0.78rem; color: var(--muted); font-weight: 400; }}
  .muted {{ color: var(--muted); font-size: 0.84rem; }}
  code {{ background: #0F172A; padding: 1px 5px; border-radius: 4px; font-size: 0.78rem; color: #CBD5E1; }}
  footer {{ text-align: center; color: var(--muted); font-size: 0.76rem; margin-top: 26px; }}
</style>
</head>
<body>
<header>
  <div>
    <h1>CTI-Verify <span>v4.5</span> — Executive SOC Scorecard</h1>
    <div class="sub">Citation-Assisted &amp; Pure Prose Auto-Regime &bull; Full-Context B2 (120k) &bull; Unseen CISA + Non-CISA Holdout Audit</div>
  </div>
  <div class="badge">Preliminary PoC (RO3) &bull; Generated {_esc(gen_ts)}</div>
</header>

<section class="kpi-grid">
  <div class="kpi"><div class="k">Paired CISA Corpus</div><div class="v">{adv_n}</div><div class="d">{eval_summary.get('kb_technique_count', 0)} ATT&CK techs &bull; {eval_summary.get('procedure_count', 0)} procs</div></div>
  <div class="kpi"><div class="k">STIX 2.1 Gate</div><div class="v">{stix_ok}/{audit_count or adv_n}</div><div class="d">0 schema errors</div></div>
  <div class="kpi"><div class="k">YARA-X Compiler</div><div class="v">{yara_ok}/{audit_count or adv_n}</div><div class="d">VirusTotal yara-x gate</div></div>
  <div class="kpi"><div class="k">pySigma Compiler</div><div class="v">{sigma_ok}/{audit_count or adv_n}</div><div class="d">Splunk SPL + Elastic Lucene</div></div>
  <div class="kpi"><div class="k">Evidence Grounding</div><div class="v">{std_ref.get('avg_evidence_grounding_rate_pct', 100.0):.1f}%</div><div class="d">Exact [start:end] offsets</div></div>
  <div class="kpi"><div class="k">IoC Precision (Strict)</div><div class="v">{tax.get('strict_stix_precision', std_ref.get('ioc_precision', 0))*100:.1f}%</div><div class="d">Noise-only eff: {tax.get('effective_noise_only_precision_strict_tp', 0)*100:.1f}%</div></div>
</section>

<div class="grid2">
  <div class="card">
    <h2>Standard CISA Benchmark (With Explicit IDs)</h2>
    <table>
      <thead><tr><th>System</th><th class="num">TTP P</th><th class="num">TTP R</th><th class="num">Strict F1</th><th class="num">Parent F1</th><th class="num">Ground.</th><th class="num">Time</th></tr></thead>
      <tbody>{std_rows}</tbody>
    </table>
  </div>
  <div class="card">
    <h2>Blind-Prose Benchmark (Zero ATT&CK IDs / Tables)</h2>
    <table>
      <thead><tr><th>System</th><th class="num">TTP P</th><th class="num">TTP R</th><th class="num">Strict F1</th><th class="num">Parent F1</th><th class="num">Ground.</th><th class="num">Time</th></tr></thead>
      <tbody>{bl_rows or '<tr><td colspan="7" class="muted">Run cti-verify eval --ablation --blind</td></tr>'}</tbody>
    </table>
  </div>
</div>

<div class="card">
  <h2>IoC False-Positive Taxonomy Audit (Strict STIX vs. Effective Noise-Only)</h2>
  <div class="bar">
    <div class="seg" style="width:{tp_n/tot_pred*100:.2f}%;background:var(--teal);" title="Strict STIX TP: {tp_n}"></div>
    <div class="seg" style="width:{c_n/tot_pred*100:.2f}%;background:var(--sky);" title="Unlisted Narrative CVEs: {c_n}"></div>
    <div class="seg" style="width:{h_n/tot_pred*100:.2f}%;background:var(--indigo);" title="Unlisted Narrative Hashes: {h_n}"></div>
    <div class="seg" style="width:{r_n/tot_pred*100:.2f}%;background:var(--amber);" title="True Residual Noise FPs: {r_n}"></div>
  </div>
  <div class="legend">
    <span><i style="background:var(--teal)"></i>Strict STIX TP: <strong>{tp_n}</strong></span>
    <span><i style="background:var(--sky)"></i>Unlisted Narrative CVEs: <strong>{c_n}</strong></span>
    <span><i style="background:var(--indigo)"></i>Unlisted Narrative Hashes: <strong>{h_n}</strong></span>
    <span><i style="background:var(--amber)"></i>True Residual Noise FPs: <strong>{r_n}</strong></span>
    <span>&bull; Effective Noise-Only Precision (excl. narrative CVEs/hashes): <strong style="color:#5EEAD4">{tax.get('effective_noise_only_precision_strict_tp', 0)*100:.2f}%</strong></span>
    <span>&bull; Incl. grounded narrative CVEs/hashes: <strong style="color:#86EFAC">{tax.get('effective_noise_only_precision_incl_narrative', 0)*100:.2f}%</strong></span>
  </div>
</div>

<div class="card">
  <h2>Unseen Holdout Generalization (Zero-Touch CISA + Non-CISA Cross-Agency)</h2>
  {holdout_html}
</div>

<div class="grid2">
  <div class="card">
    <h2>Cross-Campaign Correlation</h2>
    {corr_html}
  </div>
  <div class="card">
    <h2>Adversarial Noise &amp; Malformed-STIX Stress Test</h2>
    {stress_html}
  </div>
</div>

<div class="card">
  <h2>Paired Wilcoxon Signed-Rank &amp; 1,000-Bootstrap 95% CI</h2>
  <table>
    <thead><tr><th>Comparison</th><th class="num">Mean Diff</th><th class="num">95% CI</th><th class="num">p-value</th><th class="num">Sig (p&lt;0.05)</th></tr></thead>
    <tbody>{stat_rows}</tbody>
  </table>
</div>

<div class="card">
  <h2>Per-Advisory Breakdown ({adv_n} Advisories)</h2>
  <table>
    <thead><tr><th>Advisory</th><th class="num">GT IoCs</th><th class="num">TP IoCs</th><th class="num">Filtered</th><th class="num">LOLRMM</th><th class="num">GT TTPs</th><th class="num">AB Blind F1</th><th class="num">AB Parent F1</th><th class="num">SB2 Parent F1</th></tr></thead>
    <tbody>{''.join(per_rows)}</tbody>
  </table>
</div>

<footer>UniKL MIIT &bull; IDB30102 Group O &bull; CTI-Verify v4.5 (Frozen Engine Out-of-Sample Audit) &bull; Self-contained report (zero external CDN requests)</footer>
</body>
</html>
"""
    out.write_text(html, encoding="utf-8")
    return out

