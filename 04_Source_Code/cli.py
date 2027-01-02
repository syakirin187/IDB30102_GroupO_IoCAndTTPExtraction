"""CTI-Verify v4.5 installable CLI (`typer` + `rich`) — Mode C Offline CPU Default.

Subcommands:
  cti-verify analyze <file_or_url>      Analyze PDF/TXT/MD/HTML/URL -> STIX, Nav, Sigma, Splunk/Elastic, YARA-X, MISP, ZIP
  cti-verify batch                      Process an entire advisory directory
  cti-verify eval [--ablation --blind]  Standard + Blind-Prose dual benchmark, taxonomy & executive scorecard
  cti-verify fetch                      Download ATT&CK KB, LOLRMM & paired CISA advisories
  cti-verify correlate                  Cross-advisory CVE/TTP/IoC correlation & heatmap
  cti-verify stress-test                Adversarial benign-decoy & malformed-STIX robustness test
  cti-verify web                        Launch dark obsidian SOC Web Console (FastAPI + offline UI)
  cti-verify serve                      Launch FastAPI REST microservice (/docs OpenAPI)
  cti-verify doctor                     Verify Python, deps, KB & domain model caches, YARA-X, pySigma & STIX
  cti-verify ui                         Launch dark SOC 6-tab Streamlit Analyst Workbench
"""

from __future__ import annotations

import csv
import importlib.metadata
import io
import json
import os
import platform
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

_THIS_DIR = Path(__file__).resolve().parent
_REPO_ROOT = _THIS_DIR.parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

from attack_mapper import AttackMapper
from baselines import run_llm_baseline
from correlator import correlate_bundles
from evaluate import evaluate_corpus, evaluate_holdout
from explainer import render_html_report
from exporters import (
    build_stix_graph,
    export_attack_navigator_layer,
    export_case_pack_zip,
    export_misp_event,
    export_pyvis_graph,
    export_sigma_rule,
    export_yara_rule,
)
from ingest import AdvisoryDocument, load_advisory, load_advisory_blind
from ioc_extractor import extract_iocs
from misp_filter import BenignIoCFilter
from stix_builder import build_stix_bundle
from stress_test import run_stress_test

_WINDOWLESS_LOG_FH: Any = None


def _ensure_stdio_for_windowless() -> Optional[Path]:
    """Ensure sys.stdout/sys.stderr are writable streams under windowless pythonw.exe."""
    global _WINDOWLESS_LOG_FH, console
    if sys.stdout is not None and sys.stderr is not None:
        return None
    log_path: Optional[Path] = None
    if _WINDOWLESS_LOG_FH is None or getattr(_WINDOWLESS_LOG_FH, "closed", False):
        candidate = Path(tempfile.gettempdir()) / "cti_verify_desktop.log"
        try:
            _WINDOWLESS_LOG_FH = candidate.open("a", encoding="utf-8", errors="replace", buffering=1)
            log_path = candidate
        except OSError:
            _WINDOWLESS_LOG_FH = open(os.devnull, "w", encoding="utf-8")
            log_path = None
    else:
        name = getattr(_WINDOWLESS_LOG_FH, "name", "")
        if name and name != os.devnull:
            log_path = Path(name)
    if sys.stdout is None:
        sys.stdout = _WINDOWLESS_LOG_FH
    if sys.stderr is None:
        sys.stderr = _WINDOWLESS_LOG_FH
    console = Console(file=sys.stdout, force_terminal=False)
    return log_path


_ensure_stdio_for_windowless()
console = Console(file=sys.stdout, force_terminal=False) if _WINDOWLESS_LOG_FH is not None else Console()

app = typer.Typer(
    name="cti-verify",
    help=(
        "CTI-Verify v4.5 — Explainable Hybrid Framework for Section-Aware IoC & MITRE ATT&CK "
        "Extraction (ATTACK-BERT + SecureBERT 2.0), Verification, Compilation & REST API (Mode C Offline CPU)."
    ),
    add_completion=False,
    no_args_is_help=True,
)


def run_pipeline_on_doc(
    doc: AdvisoryDocument,
    output_dir: Optional[Path],
    benign_filter: BenignIoCFilter,
    mapper: AttackMapper,
    ttp_threshold: Optional[float] = None,
    min_cosine: Optional[float] = None,
    top_k: int = 5,
    soft_flag_shared_infra: bool = True,
    enable_lolrmm_recovery: bool = True,
    blind_mode: bool = False,
    llm_baseline: bool = False,
) -> Dict[str, Any]:
    t0 = time.perf_counter()

    # Stage 1A & 1B (IoCs always extracted cleanly; Blind redacts ATT&CK IDs/tables only)
    raw_iocs = extract_iocs(doc)
    verified_iocs, excluded_iocs = benign_filter.filter_iocs(
        raw_iocs,
        soft_flag_shared_infra=soft_flag_shared_infra,
        enable_lolrmm_recovery=enable_lolrmm_recovery,
    )

    # Stage 2A & 2B (automatic anchor-count regime inside AttackMapper; zero peeking)
    verified_ttps, flagged_ttps = mapper.map_document(
        doc,
        top_k=top_k,
        threshold=ttp_threshold,
        min_cosine=min_cosine,
    )

    # Stage 4: STIX 2.1 Bundle + Mandatory stix2-validator Gate
    stix_out = (output_dir / "stix_bundles" / f"{doc.doc_id}_stix21.json") if output_dir else None
    stix_result = build_stix_bundle(
        doc_id=doc.doc_id,
        source_path=doc.source_path,
        verified_iocs=verified_iocs,
        verified_ttps=verified_ttps,
        output_path=stix_out,
    )

    # Exporters + Real Compiler Gates (pySigma -> Splunk/Elastic & yara-x)
    nav_out = (output_dir / "navigator_layers" / f"{doc.doc_id}_navigator.json") if output_dir else None
    nav_layer = export_attack_navigator_layer(doc.doc_id, verified_ttps, flagged_ttps, output_path=nav_out)

    sigma_out = (output_dir / "sigma_rules" / f"{doc.doc_id}_sigma.yml") if output_dir else None
    siem_dir = (output_dir / "siem_queries") if output_dir else None
    sigma_yaml, siem_info = export_sigma_rule(
        doc.doc_id, verified_iocs, verified_ttps,
        output_path=sigma_out, siem_output_dir=siem_dir, return_compile_info=True,
    )

    yara_out = (output_dir / "yara_rules" / f"{doc.doc_id}.yar") if output_dir else None
    yara_text, yara_info = export_yara_rule(
        doc.doc_id, verified_iocs, verified_ttps, output_path=yara_out, return_compile_info=True
    )

    misp_out = (output_dir / "misp_events" / f"{doc.doc_id}_misp.json") if output_dir else None
    misp_event = export_misp_event(
        doc.doc_id, verified_iocs, verified_ttps, excluded_iocs=excluded_iocs, output_path=misp_out
    )

    graph = build_stix_graph(doc.doc_id, verified_iocs, verified_ttps)
    graph_out = (output_dir / "threat_graphs" / f"{doc.doc_id}_graph.html") if output_dir else None
    graph_html = export_pyvis_graph(
        graph,
        output_path=graph_out,
        dark_mode=True,
        title=f"{doc.doc_id} — Threat Graph",
        subtitle=f"{len(verified_iocs)} IoCs · {len(verified_ttps)} TTPs · Offline Dark SOC",
    )

    runtime_seconds = round(time.perf_counter() - t0, 4)

    html_out = (output_dir / "html_reports" / f"{doc.doc_id}_report.html") if output_dir else None
    html_report, grounding_rate, grounding_errors = render_html_report(
        doc=doc,
        verified_iocs=verified_iocs,
        excluded_iocs=excluded_iocs,
        verified_ttps=verified_ttps,
        flagged_ttps=flagged_ttps,
        schema_error_count=stix_result.schema_error_count,
        runtime_seconds=runtime_seconds,
        verifier_mode=mapper.verifier,
        output_path=html_out,
    )

    rows: List[List[Any]] = [["category", "type", "value", "rule_or_gate", "score_or_conf", "reason"]]
    for item in excluded_iocs:
        rows.append(["excluded_benign_ioc", item["ioc_type"], item["value"], item.get("warninglist_name", ""), item.get("confidence", 1.0), item.get("reason", "")])
    for item in verified_iocs:
        if str(item.get("verdict", "")).startswith("retained_flagged"):
            rows.append([item["verdict"], item["ioc_type"], item["value"], item.get("warninglist_name", ""), item.get("confidence", 0.85), item.get("reason", "")])
    for ttp in flagged_ttps:
        rows.append(["flagged_ttp_review", ttp.attack_id, ttp.name, "ttp_confidence_gate", ttp.confidence, ttp.justification])
    for qobj in stix_result.quarantined_objects:
        rows.append(["quarantined_stix", qobj.get("object_type", ""), qobj.get("object_id", ""), "stix2_validator_gate", 0.0, "; ".join(qobj.get("errors", []))])

    if output_dir is not None:
        audit_dir = output_dir / "audit_logs"
        audit_dir.mkdir(parents=True, exist_ok=True)
        audit_csv_path = audit_dir / f"{doc.doc_id}_audit.csv"
        with audit_csv_path.open("w", newline="", encoding="utf-8") as fh:
            csv.writer(fh).writerows(rows)
        audit_csv_text = audit_csv_path.read_text(encoding="utf-8")
    else:
        buf = io.StringIO()
        csv.writer(buf).writerows(rows)
        audit_csv_text = buf.getvalue()

    zip_out = (output_dir / "case_packs" / f"{doc.doc_id}_case_pack.zip") if output_dir else None
    case_pack_zip = export_case_pack_zip(
        doc_id=doc.doc_id,
        stix_bundle_dict=stix_result.bundle_dict,
        navigator_layer=nav_layer,
        sigma_yaml=sigma_yaml,
        siem_compile_info=siem_info,
        yara_text=yara_text,
        misp_event=misp_event,
        html_report=html_report,
        graph_html=graph_html,
        audit_csv_text=audit_csv_text,
        output_path=zip_out,
    )

    llm_info = run_llm_baseline(doc) if llm_baseline else None
    lolrmm_count = sum(1 for i in verified_iocs if i.get("verdict") == "retained_flagged_dual_use_rmm")

    audit_payload: Dict[str, Any] = {
        "status": "preliminary_proof_of_concept",
        "doc_id": doc.doc_id,
        "source_path": doc.source_path,
        "kb_path": str(mapper.kb_path),
        "lolrmm_path": str(benign_filter.lolrmm_path),
        "verifier": mapper.verifier,
        "blind_mode": blind_mode,
        "ttp_threshold": ttp_threshold,
        "min_cosine": min_cosine,
        "soft_flag_shared_infra": soft_flag_shared_infra,
        "enable_lolrmm_recovery": enable_lolrmm_recovery,
        "yara_x_compiled": bool(yara_info["yara_x_compiled"]),
        "yara_x_errors": yara_info["errors"],
        "sigma_compiled": bool(siem_info["sigma_compiled"]),
        "sigma_errors": siem_info["errors"],
        "runtime_seconds": runtime_seconds,
        "evidence_grounding_rate_pct": grounding_rate,
        "grounding_errors": grounding_errors,
        "counts": {
            "raw_iocs": len(raw_iocs),
            "verified_iocs": len(verified_iocs),
            "lolrmm_recovered_iocs": lolrmm_count,
            "excluded_benign_iocs": len(excluded_iocs),
            "verified_ttps": len(verified_ttps),
            "flagged_ttps": len(flagged_ttps),
            "stix_objects": len(stix_result.bundle_dict.get("objects", [])),
            "stix_schema_errors": stix_result.schema_error_count,
            "stix_quarantined_objects": len(stix_result.quarantined_objects),
            "navigator_techniques": len(nav_layer.get("techniques", [])),
            "graph_nodes": graph.number_of_nodes(),
            "graph_edges": graph.number_of_edges(),
        },
        "excluded_iocs": excluded_iocs,
        "flagged_ttps": [t.to_dict() for t in flagged_ttps],
        "stix_validation": stix_result.to_summary_dict(),
        "outputs": {
            "stix_bundle": str(stix_out) if stix_out else None,
            "html_report": str(html_out) if html_out else None,
            "navigator_layer": str(nav_out) if nav_out else None,
            "threat_graph": str(graph_out) if graph_out else None,
            "sigma_rule": str(sigma_out) if sigma_out else None,
            "siem_queries": str(siem_dir / f"{doc.doc_id}_queries.json") if siem_dir else None,
            "yara_rule": str(yara_out) if yara_out else None,
            "misp_event": str(misp_out) if misp_out else None,
            "case_pack_zip": str(zip_out) if zip_out else None,
        },
        **({"llm_baseline": llm_info} if llm_info else {}),
    }

    if output_dir is not None:
        (output_dir / "audit_logs" / f"{doc.doc_id}_audit.json").write_text(json.dumps(audit_payload, indent=2), encoding="utf-8")

    return {
        "audit": audit_payload,
        "doc": doc,
        "verified_iocs": verified_iocs,
        "excluded_iocs": excluded_iocs,
        "verified_ttps": verified_ttps,
        "flagged_ttps": flagged_ttps,
        "stix_result": stix_result,
        "navigator_layer": nav_layer,
        "sigma_yaml": sigma_yaml,
        "siem_compile_info": siem_info,
        "yara_text": yara_text,
        "yara_compile_info": yara_info,
        "misp_event": misp_event,
        "graph_html": graph_html,
        "html_report": html_report,
        "audit_csv_text": audit_csv_text,
        "case_pack_zip": case_pack_zip,
        "grounding_rate": grounding_rate,
        "runtime_seconds": runtime_seconds,
    }


def process_advisory(
    advisory_path: Path,
    output_dir: Path,
    benign_filter: BenignIoCFilter,
    mapper: AttackMapper,
    ttp_threshold: Optional[float] = None,
    min_cosine: Optional[float] = None,
    top_k: int = 5,
    soft_flag_shared_infra: bool = True,
    enable_lolrmm_recovery: bool = True,
    blind_mode: bool = False,
    llm_baseline: bool = False,
) -> Dict[str, Any]:
    doc = load_advisory(advisory_path)
    if blind_mode:
        doc = load_advisory_blind(doc)
    return run_pipeline_on_doc(
        doc=doc,
        output_dir=output_dir,
        benign_filter=benign_filter,
        mapper=mapper,
        ttp_threshold=ttp_threshold,
        min_cosine=min_cosine,
        top_k=top_k,
        soft_flag_shared_infra=soft_flag_shared_infra,
        enable_lolrmm_recovery=enable_lolrmm_recovery,
        blind_mode=blind_mode,
        llm_baseline=llm_baseline,
    )["audit"]


def _render_batch_table(results: List[Dict[str, Any]]) -> None:
    table = Table(title="CTI-Verify v4.5 Pipeline Summary (Mode C Default / Optional Mode D)", show_lines=False)
    table.add_column("Advisory", style="bold cyan")
    table.add_column("IoCs", justify="right")
    table.add_column("Filt.", justify="right", style="yellow")
    table.add_column("TTPs", justify="right", style="bold cyan")
    table.add_column("STIX", justify="right")
    table.add_column("YARA-X", justify="right")
    table.add_column("pySigma", justify="right")
    table.add_column("Ground.", justify="right")
    table.add_column("Time", justify="right")

    for res in results:
        c = res["counts"]
        stix_s = "[bold green]0[/bold green]" if c["stix_schema_errors"] == 0 else f"[bold red]{c['stix_schema_errors']}[/bold red]"
        yx_s = "[green]OK[/green]" if res.get("yara_x_compiled") else "[red]ERR[/red]"
        sg_s = "[green]OK[/green]" if res.get("sigma_compiled") else "[red]ERR[/red]"
        gv = res["evidence_grounding_rate_pct"]
        g_s = f"[green]{gv:.1f}%[/green]" if gv >= 100.0 else f"[red]{gv:.1f}%[/red]"
        table.add_row(res["doc_id"], str(c["verified_iocs"]), str(c["excluded_benign_iocs"]), str(c["verified_ttps"]), stix_s, yx_s, sg_s, g_s, f"{res['runtime_seconds']:.2f}s")
    console.print(table)


def _init_engines(kb_path: Optional[str], verifier: str) -> tuple[BenignIoCFilter, AttackMapper]:
    eff_verifier = "tfidf" if verifier == "llm" else verifier
    with console.status("[bold cyan]Loading MISP Warninglists, CIDR index, LOLRMM & ATT&CK KB...[/bold cyan]"):
        benign_filter = BenignIoCFilter()
        mapper = AttackMapper(kb_path=kb_path, verifier=eff_verifier)
    console.print(
        f"[green]Ready:[/green] [bold]{len(mapper.techniques)}[/bold] ATT&CK techniques, "
        f"[bold]{mapper.procedure_count}[/bold] procedures, "
        f"[bold]{len(mapper.tool_to_tids)}[/bold] tool priors, "
        f"[bold]{len(benign_filter._cidr_index)}[/bold] IPv4 CIDRs, "
        f"[bold]{len(benign_filter.lolrmm_domains)}[/bold] LOLRMM domains "
        f"(verifier=[bold]{mapper.verifier}[/bold])."
    )
    return benign_filter, mapper


@app.command("analyze")
def cmd_analyze(
    source: Optional[str] = typer.Argument(None),
    url: Optional[str] = typer.Option(None, "--url"),
    output_dir: Path = typer.Option(_REPO_ROOT / "06_Results_or_Expected_Output", "--output-dir", "-o"),
    kb_path: Optional[str] = typer.Option(None, "--kb-path"),
    verifier: str = typer.Option("tfidf", "--verifier", help="tfidf | minilm | attack_bert | rerank | hybrid_llm | llm"),
    blind: bool = typer.Option(False, "--blind", help="Redact all ATT&CK IDs & summary tables before mapping."),
    ttp_threshold: Optional[float] = typer.Option(None, "--ttp-threshold"),
    min_cosine: Optional[float] = typer.Option(None, "--min-cosine"),
    top_k: int = typer.Option(3, "--top-k"),
    soft_flag_shared_infra: bool = typer.Option(True, "--soft-flag-shared-infra/--hard-drop-shared-infra"),
    enable_lolrmm: bool = typer.Option(True, "--enable-lolrmm/--disable-lolrmm"),
    llm_baseline: bool = typer.Option(False, "--llm-baseline"),
) -> None:
    target = url or source
    if not target:
        console.print("[bold red]Error:[/bold red] Provide a file path or --url https://...")
        raise typer.Exit(code=1)
    benign_filter, mapper = _init_engines(kb_path, verifier)
    output_dir.mkdir(parents=True, exist_ok=True)
    doc = load_advisory(target)
    if blind:
        doc = load_advisory_blind(doc)
    res = run_pipeline_on_doc(
        doc=doc, output_dir=output_dir, benign_filter=benign_filter, mapper=mapper,
        ttp_threshold=ttp_threshold, min_cosine=min_cosine, top_k=top_k,
        soft_flag_shared_infra=soft_flag_shared_infra, enable_lolrmm_recovery=enable_lolrmm,
        blind_mode=blind, llm_baseline=(llm_baseline or verifier == "llm"),
    )["audit"]
    _render_batch_table([res])
    if res["counts"]["stix_schema_errors"] != 0 or not res["yara_x_compiled"] or not res["sigma_compiled"] or res["evidence_grounding_rate_pct"] < 100.0:
        raise typer.Exit(code=1)


@app.command("batch")
def cmd_batch(
    input_dir: Path = typer.Option(_REPO_ROOT / "05_Data_or_Sample_Input" / "advisories", "--input-dir", "-i"),
    output_dir: Path = typer.Option(_REPO_ROOT / "06_Results_or_Expected_Output", "--output-dir", "-o"),
    kb_path: Optional[str] = typer.Option(None, "--kb-path"),
    verifier: str = typer.Option("tfidf", "--verifier", help="tfidf | minilm | attack_bert | rerank | hybrid_llm | llm"),
    blind: bool = typer.Option(False, "--blind"),
    ttp_threshold: Optional[float] = typer.Option(None, "--ttp-threshold"),
    min_cosine: Optional[float] = typer.Option(None, "--min-cosine"),
    top_k: int = typer.Option(3, "--top-k"),
    soft_flag_shared_infra: bool = typer.Option(True, "--soft-flag-shared-infra/--hard-drop-shared-infra"),
    enable_lolrmm: bool = typer.Option(True, "--enable-lolrmm/--disable-lolrmm"),
    llm_baseline: bool = typer.Option(False, "--llm-baseline"),
) -> None:
    files = sorted(p for p in input_dir.iterdir() if p.is_file() and p.suffix.lower() in {".txt", ".md", ".html", ".htm", ".pdf"})
    if not files:
        console.print(f"[bold red]Error:[/bold red] No advisory files found in {input_dir}")
        raise typer.Exit(code=1)
    benign_filter, mapper = _init_engines(kb_path, verifier)
    output_dir.mkdir(parents=True, exist_ok=True)
    summaries: List[Dict[str, Any]] = []
    any_err = False
    for fpath in files:
        res = process_advisory(
            fpath, output_dir, benign_filter, mapper,
            ttp_threshold=ttp_threshold, min_cosine=min_cosine, top_k=top_k,
            soft_flag_shared_infra=soft_flag_shared_infra, enable_lolrmm_recovery=enable_lolrmm,
            blind_mode=blind, llm_baseline=(llm_baseline or verifier == "llm"),
        )
        summaries.append(res)
        if res["counts"]["stix_schema_errors"] != 0 or not res["yara_x_compiled"] or not res["sigma_compiled"] or res["evidence_grounding_rate_pct"] < 100.0:
            any_err = True
    _render_batch_table(summaries)
    if any_err:
        raise typer.Exit(code=1)


@app.command("eval")
def cmd_eval(
    input_dir: Path = typer.Option(_REPO_ROOT / "05_Data_or_Sample_Input" / "advisories", "--input-dir", "-i"),
    output_dir: Path = typer.Option(_REPO_ROOT / "06_Results_or_Expected_Output", "--output-dir", "-o"),
    kb_path: Optional[str] = typer.Option(None, "--kb-path"),
    verifier: str = typer.Option("tfidf", "--verifier", help="tfidf | minilm | attack_bert | rerank | hybrid_llm | llm"),
    ttp_threshold: Optional[float] = typer.Option(None, "--ttp-threshold"),
    min_cosine: Optional[float] = typer.Option(None, "--min-cosine"),
    top_k: int = typer.Option(3, "--top-k"),
    soft_flag_shared_infra: bool = typer.Option(True, "--soft-flag-shared-infra/--hard-drop-shared-infra"),
    enable_lolrmm: bool = typer.Option(True, "--enable-lolrmm/--disable-lolrmm"),
    ablation: bool = typer.Option(False, "--ablation"),
    blind: bool = typer.Option(False, "--blind", help="Also run Blind-Prose benchmark (zero ATT&CK IDs/tables)."),
    llm_baseline: bool = typer.Option(False, "--llm-baseline"),
    holdout: bool = typer.Option(False, "--holdout", help="Run zero-touch evaluation on unseen CISA + non-CISA holdout sets."),
) -> None:
    if holdout:
        with console.status("[bold cyan]Running ZERO-TOUCH frozen holdout evaluation (CISA + Non-CISA)...[/bold cyan]"):
            hs = evaluate_holdout(
                holdout_cisa_dir=_REPO_ROOT / "05_Data_or_Sample_Input" / "holdout_advisories",
                holdout_non_cisa_dir=_REPO_ROOT / "05_Data_or_Sample_Input" / "holdout_non_cisa",
                output_dir=output_dir,
                kb_path=kb_path,
                run_llm=True,
                top_k=top_k,
            )
        t_hc = Table(title=f"Unseen CISA Holdout — Standard ({hs['cisa_holdout_count']} advisories, FROZEN engine)")
        for col in ("System", "IoC P", "IoC F1", "Strict F1", "Parent F1", "STIX Err %", "Ground."):
            t_hc.add_column(col, justify="left" if col == "System" else "right")
        for k, s in hs["cisa_holdout"]["standard"].items():
            t_hc.add_row(k, f"{s['ioc_precision']:.4f}", f"{s['ioc_f1']:.4f}", f"{s['ttp_macro_f1']:.4f}", f"{s['parent_ttp_macro_f1']:.4f}", f"{s['avg_schema_error_rate_pct']:.1f}%", f"{s['avg_evidence_grounding_rate_pct']:.1f}%")
        console.print(t_hc)

        t_hb = Table(title="Unseen CISA Holdout — Blind-Prose (AUTO prose_inference regime)")
        for col in ("System", "TTP P", "TTP R", "Strict F1", "Parent F1", "Ground."):
            t_hb.add_column(col, justify="left" if col == "System" else "right")
        for k, s in hs["cisa_holdout"]["blind"].items():
            t_hb.add_row(k, f"{s['ttp_precision']:.4f}", f"{s['ttp_recall']:.4f}", f"{s['ttp_macro_f1']:.4f}", f"{s['parent_ttp_macro_f1']:.4f}", f"{s['avg_evidence_grounding_rate_pct']:.1f}%")
        console.print(t_hb)

        t_nc = Table(title=f"Non-CISA Cross-Agency Holdout ({hs['non_cisa_holdout_count']} reports)")
        for col in ("Report", "Agency", "Regime", "IoCs", "Filt.", "TTPs", "STIX", "YARA-X", "pySigma", "Ground."):
            t_nc.add_column(col, justify="left" if col in {"Report", "Agency", "Regime"} else "right")
        for r in hs["non_cisa_holdout"]:
            t_nc.add_row(r["doc_id"], r["agency"], r["regime_selected"], str(r["verified_iocs"]), str(r["filtered_benign"]), str(r["verified_ttps"]), str(r["stix_errors"]), "OK" if r["yara_x_compiled"] else "ERR", "OK" if r["sigma_compiled"] else "ERR", f"{r['grounding_pct']:.1f}%")
        console.print(t_nc)
        return

    with console.status("[bold cyan]Running RO3 dual evaluation across paired CISA advisories...[/bold cyan]"):
        summary = evaluate_corpus(
            input_dir=input_dir, output_dir=output_dir, kb_path=kb_path, verifier=verifier,
            ttp_threshold=ttp_threshold, min_cosine=min_cosine, top_k=top_k,
            soft_flag_shared_infra=soft_flag_shared_infra, enable_lolrmm_recovery=enable_lolrmm,
            ablation=ablation, blind=blind, run_llm=llm_baseline,
        )

    agg = summary["aggregate"]
    t_std = Table(title=f"Standard CISA Benchmark ({summary['advisory_count']} advisories)")
    for col in ("System", "IoC P", "IoC F1", "IoC FP", "Strict F1", "Parent F1", "STIX Err %", "Ground.", "Avg Time"):
        t_std.add_column(col, justify="left" if col == "System" else "right")
    for k in ("B1_Regex_Only", "B2_ZeroShot_Nemotron_16k", "B2_ZeroShot_Nemotron_FullContext", "Mode_C_Fast_TFIDF", "Mode_C_Semantic_MiniLM", "Mode_C_ATTACK_BERT", "Mode_D_Hybrid_Nemotron"):
        if k not in agg: continue
        s = agg[k]
        t_std.add_row(
            k, f"{s['ioc_precision']:.4f}", f"{s['ioc_f1']:.4f}", str(s["ioc_fp"]),
            f"{s['ttp_macro_f1']:.4f}", f"{s.get('parent_ttp_macro_f1', s['ttp_macro_f1']):.4f}",
            f"{s['avg_schema_error_rate_pct']:.1f}%", f"{s['avg_evidence_grounding_rate_pct']:.1f}%",
            f"{s['avg_runtime_seconds']:.2f}s",
        )
    console.print(t_std)

    if summary.get("blind_benchmark"):
        bagg = summary["blind_benchmark"]["aggregate"]
        t_bl = Table(title="Blind-Prose Benchmark (ZERO ATT&CK IDs / Summary Tables)")
        for col in ("System", "TTP P", "TTP R", "Strict F1", "Parent F1", "Ground.", "Avg Time"):
            t_bl.add_column(col, justify="left" if col == "System" else "right")
        for k in ("B1_Blind_Regex", "B2_Blind_ZeroShot_Nemotron_16k", "B2_Blind_ZeroShot_Nemotron_FullContext", "Mode_C_Fast_TFIDF_Blind", "Mode_C_Semantic_MiniLM_Blind", "Mode_C_ATTACK_BERT_Blind", "Mode_C_SecureBERT2_Rerank_Blind", "Mode_D_Hybrid_Nemotron_Blind"):
            if k not in bagg: continue
            s = bagg[k]
            t_bl.add_row(
                k, f"{s['ttp_precision']:.4f}", f"{s['ttp_recall']:.4f}",
                f"{s['ttp_macro_f1']:.4f}", f"{s.get('parent_ttp_macro_f1', s['ttp_macro_f1']):.4f}",
                f"{s['avg_evidence_grounding_rate_pct']:.1f}%", f"{s['avg_runtime_seconds']:.2f}s",
            )
        console.print(t_bl)

    cmp_m = agg["comparison"]
    st = summary["statistical_tests"]
    tax = summary.get("ioc_fp_taxonomy", {})
    console.print(
        Panel.fit(
            f"[bold]IoC Precision (Strict):[/bold] [green]{tax.get('strict_stix_precision', 0)*100:.2f}%[/green] "
            f"(+{cmp_m['ioc_precision_gain_abs_pct']:.2f} pp, p={st['tfidf_vs_b1_ioc_precision']['p_value']:.4f})  |  "
            f"[bold]FP Reduction:[/bold] [green]{cmp_m['unsupported_ioc_fp_reduction_pct']:.2f}%[/green]\n"
            f"[bold]FP Taxonomy:[/bold] {tax.get('unlisted_narrative_cves_count', 0)} unlisted CVEs, "
            f"{tax.get('unlisted_narrative_hashes_count', 0)} unlisted hashes, "
            f"{tax.get('true_residual_noise_fps_count', 0)} residual noise FPs  |  "
            f"[bold]Eff. Noise-Only P:[/bold] [cyan]{tax.get('effective_noise_only_precision_strict_tp', 0)*100:.2f}%[/cyan]\n"
            f"[bold]Scorecard:[/bold] {summary.get('executive_scorecard', '')}",
            border_style="green",
        )
    )


@app.command("correlate")
def cmd_correlate(
    stix_dir: Path = typer.Option(_REPO_ROOT / "06_Results_or_Expected_Output" / "stix_bundles", "--stix-dir"),
    output_dir: Path = typer.Option(_REPO_ROOT / "06_Results_or_Expected_Output" / "campaign_correlation", "--output-dir", "-o"),
    min_shared_ttp_freq: int = typer.Option(2, "--min-freq"),
) -> None:
    res = correlate_bundles(stix_dir=stix_dir, output_dir=output_dir, min_shared_ttp_freq=min_shared_ttp_freq)
    console.print(Panel.fit(f"[bold]Cross-Campaign Correlation[/bold]\nAdvisories: {res['advisory_count']} | Shared CVEs: {res['shared_cve_count']} | Shared TTPs: {res['shared_ttp_count']} | Shared IoCs: {res['shared_ioc_count']}", border_style="cyan"))


@app.command("stress-test")
def cmd_stress_test(
    input_dir: Path = typer.Option(_REPO_ROOT / "05_Data_or_Sample_Input" / "advisories", "--input-dir", "-i"),
    output_dir: Path = typer.Option(_REPO_ROOT / "06_Results_or_Expected_Output", "--output-dir", "-o"),
    sample_count: int = typer.Option(6, "--sample-count"),
    noise_count: int = typer.Option(12, "--noise-count"),
    kb_path: Optional[str] = typer.Option(None, "--kb-path"),
) -> None:
    res = run_stress_test(input_dir=input_dir, output_dir=output_dir, sample_count=sample_count, noise_per_advisory=noise_count, kb_path=kb_path)
    b1 = res["aggregate"]["B1_Regex_Only"]; hyb = res["aggregate"]["CTI_Verify"]
    table = Table(title=f"Adversarial Stress Test ({res['advisories_tested']} advisories × {res['noise_per_advisory']} decoys)")
    for col in ("System", "FP Injection", "TP Preservation", "STIX Rejection", "Final STIX Err"):
        table.add_column(col, justify="left" if col == "System" else "right")
    table.add_row("B1 Regex-Only", f"{b1['avg_fp_injection_rate_pct']:.1f}%", f"{b1['avg_tp_preservation_pct']:.1f}%", f"{b1['avg_schema_rejection_rate_pct']:.1f}%", f"{b1['avg_final_stix_error_rate_pct']:.1f}%")
    table.add_row("[bold cyan]CTI-Verify v4.5[/bold cyan]", f"[green]{hyb['avg_fp_injection_rate_pct']:.1f}%[/green]", f"[green]{hyb['avg_tp_preservation_pct']:.1f}%[/green]", f"[green]{hyb['avg_schema_rejection_rate_pct']:.1f}%[/green]", f"[green]{hyb['avg_final_stix_error_rate_pct']:.1f}%[/green]")
    console.print(table)


@app.command("serve")
def cmd_serve(
    host: str = typer.Option("127.0.0.1", "--host"),
    port: int = typer.Option(8000, "--port"),
) -> None:
    """Launch the FastAPI REST microservice with live Swagger UI at /docs."""
    import uvicorn
    console.print(Panel.fit(f"[bold]CTI-Verify v4.5 API[/bold]\nConsole: http://{host}:{port}/\nSwagger: http://{host}:{port}/docs", border_style="cyan"))
    uvicorn.run("cti_verify.api:api_app", host=host, port=port, reload=False)


@app.command("web")
def cmd_web(
    host: str = typer.Option("127.0.0.1", "--host"),
    port: int = typer.Option(8000, "--port"),
    no_open: bool = typer.Option(False, "--no-open", help="Do not auto-open the browser tab."),
) -> None:
    """Launch the bespoke Dark Obsidian SOC Web Console served by FastAPI (100% offline)."""
    import threading
    import webbrowser
    import uvicorn

    url = f"http://{host}:{port}/"
    console.print(
        Panel.fit(
            f"[bold cyan]CTI-Verify v4.6 — Dark Obsidian SOC Web Console[/bold cyan]\n"
            f"Console: [bold]{url}[/bold]\nSwagger: {url}docs\nMode: Offline CPU · Zero CDNs",
            border_style="cyan",
        )
    )
    if not no_open:
        threading.Timer(1.2, lambda: webbrowser.open(url)).start()
    uvicorn.run("cti_verify.api:api_app", host=host, port=port, reload=False)


def _find_available_port(host: str = "127.0.0.1", preferred_port: int = 8000) -> int:
    """Return preferred_port if free on host, otherwise an OS-assigned ephemeral free port."""
    import socket

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind((host, preferred_port))
            return int(s.getsockname()[1])
        except OSError:
            pass
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((host, 0))
        return int(s.getsockname()[1])


def _wait_for_server_health(
    base_url: str,
    timeout: float = 15.0,
    thread_errors: Optional[List[BaseException]] = None,
) -> bool:
    """Poll /api/v1/health bypassing system proxies until HTTP 200 OK, failure, or timeout."""
    import urllib.request

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    deadline = time.monotonic() + timeout
    health_url = f"{base_url.rstrip('/')}/api/v1/health"
    while time.monotonic() < deadline:
        if thread_errors:
            return False
        try:
            with opener.open(health_url, timeout=0.5) as resp:
                if resp.status == 200:
                    return True
        except Exception:
            time.sleep(0.15)
    return False


def _launch_frameless_browser_fallback(url: str, width: int = 1440, height: int = 900) -> bool:
    """Try Edge/Chrome in frameless --app mode, falling back to the system default browser."""
    import shutil
    import webbrowser

    candidates = [
        shutil.which("msedge"),
        shutil.which("chrome"),
        shutil.which("google-chrome"),
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    ]
    for exe in candidates:
        if exe and Path(exe).exists():
            try:
                subprocess.Popen([exe, f"--app={url}", f"--window-size={width},{height}"])
                return True
            except OSError:
                continue
    return bool(webbrowser.open(url))


@app.command("app")
def cmd_app(
    host: str = typer.Option("127.0.0.1", "--host"),
    port: int = typer.Option(8000, "--port"),
    width: int = typer.Option(1440, "--width"),
    height: int = typer.Option(900, "--height"),
) -> None:
    """Launch CTI-Verify as a native desktop window (pywebview, Edge/Chrome --app fallback)."""
    import threading
    import traceback
    import uvicorn

    _ensure_stdio_for_windowless()
    try:
        actual_port = _find_available_port(host=host, preferred_port=port)
        url = f"http://{host}:{actual_port}/"
        t0 = time.perf_counter()
        console.print(
            Panel.fit(
                f"[bold cyan]CTI-Verify v4.5 — Native Desktop Console[/bold cyan]\n"
                f"URL: [bold]{url}[/bold]\n"
                f"Window: {width}×{height} (auto-shutdown on close)",
                border_style="cyan",
            )
        )

        try:
            from api import api_app as fastapi_app
        except ImportError:
            from cti_verify.api import api_app as fastapi_app

        config = uvicorn.Config(fastapi_app, host=host, port=actual_port, log_level="warning", log_config=None)
        server = uvicorn.Server(config)
        # Disable signal installation inside background worker thread.
        server.install_signal_handlers = lambda: None  # type: ignore[method-assign]

        thread_errors: List[BaseException] = []

        def _serve() -> None:
            try:
                server.run()
            except BaseException as exc:
                thread_errors.append(exc)

        thread = threading.Thread(target=_serve, name="cti-verify-uvicorn", daemon=True)
        thread.start()

        try:
            ready = _wait_for_server_health(url, timeout=15.0, thread_errors=thread_errors)
            elapsed = time.perf_counter() - t0
            if thread_errors:
                console.print(f"[red]Server startup failed ({elapsed:.2f}s):[/red] {thread_errors[0]}")
                sys.stderr.flush()
                raise typer.Exit(code=1)
            if ready:
                console.print(f"[green]Ready in {elapsed:.2f}s[/green]")
            else:
                console.print(f"[yellow]Warning:[/yellow] /api/v1/health did not respond within 15s ({elapsed:.2f}s); opening window anyway.")
            try:
                import webview  # type: ignore[import-untyped]

                webview.create_window(
                    "CTI-Verify — SOC Analyst Console",
                    url,
                    width=width,
                    height=height,
                    min_size=(1180, 700),
                    background_color="#070D19",
                )
                webview.start()
            except ImportError:
                console.print(
                    "[yellow]pywebview not installed.[/yellow] Launching frameless browser fallback "
                    "(install optional desktop extra via [bold]pip install pywebview[/bold])."
                )
                _launch_frameless_browser_fallback(url, width=width, height=height)
                console.print("Press [bold]Ctrl+C[/bold] to stop the local CTI-Verify server.")
                try:
                    while thread.is_alive():
                        time.sleep(0.5)
                except KeyboardInterrupt:
                    pass
        finally:
            server.should_exit = True
            thread.join(timeout=5.0)
    except typer.Exit:
        raise
    except BaseException:
        traceback.print_exc(file=sys.stderr)
        sys.stderr.flush()
        raise


@app.command("doctor")
def cmd_doctor() -> None:
    """Verify Python, 25+ dependencies, local KB caches, YARA-X, pySigma & STIX validator."""
    checks: List[tuple[str, str, str]] = []
    checks.append(("Python", "[green]OK[/green]", platform.python_version()))

    req_pkgs = [
        "ioc-finder", "tldextract", "pymispwarninglists", "mitreattack-python",
        "rank-bm25", "scikit-learn", "scipy", "PyYAML", "stix2", "stix2-validator",
        "Jinja2", "requests", "beautifulsoup4", "yara-x", "pysigma",
        "pysigma-backend-splunk", "pysigma-backend-elasticsearch", "typer", "rich",
        "pypdf", "streamlit", "networkx", "pyvis", "plotly", "matplotlib",
        "fastapi", "uvicorn", "python-multipart", "httpx", "sentence-transformers", "torch",
    ]
    missing = 0
    for pkg in req_pkgs:
        try:
            ver = importlib.metadata.version(pkg)
            checks.append((f"pkg:{pkg}", "[green]OK[/green]", ver))
        except importlib.metadata.PackageNotFoundError:
            checks.append((f"pkg:{pkg}", "[red]MISSING[/red]", "not installed"))
            missing += 1

    try:
        pv_ver = importlib.metadata.version("pywebview")
        checks.append(("pkg:pywebview (optional desktop)", "[green]OK[/green]", pv_ver))
    except importlib.metadata.PackageNotFoundError:
        checks.append(("pkg:pywebview (optional desktop)", "[dim]OPTIONAL[/dim]", "Edge/Chrome --app fallback"))

    # Local KB caches
    for label, path in [
        ("KB:enterprise-attack.json", _REPO_ROOT / "05_Data_or_Sample_Input" / "kb" / "enterprise-attack.json"),
        ("KB:attack_bert_cache.npz", _REPO_ROOT / "05_Data_or_Sample_Input" / "kb" / "attack_bert_cache.npz"),
        ("KB:rmm_tools.json", _REPO_ROOT / "05_Data_or_Sample_Input" / "kb" / "rmm_tools.json"),
        ("Fallback:lolrmm_fallback.json", _REPO_ROOT / "05_Data_or_Sample_Input" / "fixtures" / "lolrmm_fallback.json"),
    ]:
        if path.exists():
            checks.append((label, "[green]OK[/green]", f"{path.stat().st_size:,} bytes"))
        else:
            checks.append((label, "[yellow]WARN[/yellow]", "missing (auto-built on first run / fetch)"))

    llm_cache_dir = _REPO_ROOT / "05_Data_or_Sample_Input" / "llm_cache"
    llm_n = len(list(llm_cache_dir.glob("*.json"))) if llm_cache_dir.exists() else 0
    checks.append(("Cache:llm_cache (OpenRouter $0)", "[green]OK[/green]", f"{llm_n} sanitized responses"))

    from openrouter_client import ALLOWED_FREE_MODELS, load_openrouter_api_key
    checks.append(("Guard:OpenRouter Allowlist", "[green]OK[/green]", f"{len(ALLOWED_FREE_MODELS)} NVIDIA :free models locked"))
    checks.append(("Env:OPENROUTER_API_KEY", "[green]SET[/green]" if load_openrouter_api_key() else "[dim]UNSET (optional)[/dim]", "masked (never logged)"))

    # HuggingFace domain model caches
    hf_hub = Path.home() / ".cache" / "huggingface" / "hub"
    for label, folder in [
        ("HF:basel/ATTACK-BERT", "models--basel--ATTACK-BERT"),
        ("HF:cisco-ai/SecureBERT2.0-cross_encoder", "models--cisco-ai--SecureBERT2.0-cross_encoder"),
    ]:
        mp = hf_hub / folder
        if mp.exists():
            checks.append((label, "[green]OK[/green]", "cached locally"))
        else:
            checks.append((label, "[yellow]WARN[/yellow]", "not yet cached (downloads on first use)"))

    # Compiler gates self-test
    try:
        import yara_x
        yara_x.compile('rule doc_test { strings: $a = "ok" condition: any of them }')
        checks.append(("Gate:yara-x compile", "[green]OK[/green]", "compiled test rule"))
    except Exception as exc:
        checks.append(("Gate:yara-x compile", "[red]FAIL[/red]", str(exc))); missing += 1

    try:
        from sigma.backends.elasticsearch import LuceneBackend
        from sigma.backends.splunk import SplunkBackend
        from sigma.rule import SigmaRule
        sr = SigmaRule.from_yaml("title: T\nid: 11111111-1111-4111-8111-111111111111\nstatus: experimental\nlogsource:\n  category: network_connection\n  product: windows\ndetection:\n  sel:\n    DestinationIp:\n      - 1.2.3.4\n  condition: sel\n")
        SplunkBackend().convert_rule(sr); LuceneBackend().convert_rule(sr)
        checks.append(("Gate:pySigma Splunk+Elastic", "[green]OK[/green]", "compiled SPL + Lucene"))
    except Exception as exc:
        checks.append(("Gate:pySigma Splunk+Elastic", "[red]FAIL[/red]", str(exc))); missing += 1

    try:
        import stix2
        import stix2validator
        ind = json.loads(stix2.Indicator(name="t", pattern="[ipv4-addr:value = '1.2.3.4']", pattern_type="stix").serialize())
        vr = stix2validator.validate_instance(ind, options=stix2validator.ValidationOptions(version="2.1"))
        checks.append(("Gate:stix2-validator", "[green]OK[/green]" if vr.is_valid else "[red]FAIL[/red]", "0 errors" if vr.is_valid else str(vr.errors)))
    except Exception as exc:
        checks.append(("Gate:stix2-validator", "[red]FAIL[/red]", str(exc))); missing += 1

    table = Table(title="CTI-Verify v4.5 Environment Doctor")
    table.add_column("Component", style="bold")
    table.add_column("Status")
    table.add_column("Details", style="dim")
    for name, st, det in checks:
        table.add_row(name, st, det)
    console.print(table)
    if missing > 0:
        raise typer.Exit(code=1)


@app.command("fetch")
def cmd_fetch(force: bool = typer.Option(False, "--force"), skip_kb: bool = typer.Option(False, "--skip-kb"), skip_advisories: bool = typer.Option(False, "--skip-advisories"), holdout: bool = typer.Option(False, "--holdout"), target_count: int = typer.Option(17, "--target-count")) -> None:
    fetch_script = _REPO_ROOT / "05_Data_or_Sample_Input" / "fetch_data.py"
    cmd = [sys.executable, str(fetch_script), "--target-count", str(target_count)]
    if force: cmd.append("--force")
    if skip_kb: cmd.append("--skip-kb")
    if skip_advisories: cmd.append("--skip-advisories")
    if holdout: cmd.append("--holdout")
    proc = subprocess.run(cmd, check=False)
    if proc.returncode != 0: raise typer.Exit(code=proc.returncode)


@app.command("ui")
def cmd_ui(port: int = typer.Option(8501, "--port")) -> None:
    app_script = _THIS_DIR / "app.py"
    console.print(Panel.fit(f"[bold]CTI-Verify v4.5 Dark SOC Workbench[/bold]\nhttp://localhost:{port}", border_style="cyan"))
    proc = subprocess.run([sys.executable, "-m", "streamlit", "run", str(app_script), "--server.port", str(port)], check=False)
    raise typer.Exit(code=proc.returncode)


plugins_app = typer.Typer(help="Discover and inspect drop-in CTI-Verify plugins.", no_args_is_help=True)
kb_app = typer.Typer(help="Inspect offline Knowledge Base freshness.", no_args_is_help=True)
app.add_typer(plugins_app, name="plugins")
app.add_typer(kb_app, name="kb")


@plugins_app.command("list")
def cmd_plugins_list() -> None:
    """List all discovered plugins, types, versions, and enable/disable status."""
    from plugins import PluginManager

    mgr = PluginManager()
    items = mgr.list_plugins()
    table = Table(title="CTI-Verify v4.6 Discovered Plugins")
    table.add_column("Plugin ID", style="bold cyan", no_wrap=True)
    table.add_column("Name")
    table.add_column("Kind")
    table.add_column("Version")
    table.add_column("Status")
    table.add_column("Source / Details", style="dim")
    for p in items:
        if p.get("error"):
            st = "[bold red]ERROR[/bold red]"
            det = f"{p.get('source_file', '')} — {p['error']}"
        elif p.get("enabled"):
            st = "[green]ENABLED[/green]"
            det = p.get("source_file", "")
        else:
            st = "[yellow]DISABLED[/yellow]"
            det = p.get("source_file", "")
        table.add_row(str(p["plugin_id"]), str(p["name"]), str(p["kind"]), str(p["version"]), st, det)
    console.print(table)


@kb_app.command("status")
def cmd_kb_status() -> None:
    """Display local offline Knowledge Base counts, sizes, and last-modified timestamps."""
    from providers import get_kb_freshness_status

    info = get_kb_freshness_status()
    table = Table(title="CTI-Verify v4.6 Offline Knowledge Base Status")
    table.add_column("Knowledge Base", style="bold cyan")
    table.add_column("Status")
    table.add_column("Coverage")
    table.add_column("Size", justify="right")
    table.add_column("Last Modified")
    for it in info["items"]:
        st = "[green]OK[/green]" if it["exists"] else "[yellow]MISSING[/yellow]"
        sz = f"{it['size_bytes']:,} B" if it["size_bytes"] else "pkg"
        lm = it["last_modified"] or "installed"
        table.add_row(it["name"], st, it["count_label"], sz, lm)
    console.print(table)


def entrypoint() -> None:
    _ensure_stdio_for_windowless()
    app()


if __name__ == "__main__":
    entrypoint()
