"""CTI-Verify v3.0 installable CLI (`typer` + `rich`) — Mode C Offline CPU Default.

Subcommands:
  cti-verify analyze <file_or_url>   Analyze any PDF, TXT, MD, HTML, or live URL
  cti-verify batch                   Process an entire advisory directory
  cti-verify eval [--ablation]       Run RO3 benchmark (+ 3-way semantic ablation)
  cti-verify fetch                   Download ATT&CK KB, LOLRMM catalog & paired CISA advisories
  cti-verify correlate               Cross-advisory CVE/TTP/IoC correlation & heatmap
  cti-verify stress-test             Adversarial benign-decoy & malformed-STIX robustness test
  cti-verify ui                      Launch interactive 6-tab Streamlit SOC Analyst Workbench
"""

from __future__ import annotations

import csv
import io
import json
import subprocess
import sys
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
from evaluate import evaluate_corpus
from explainer import render_html_report
from exporters import (
    build_stix_graph,
    export_attack_navigator_layer,
    export_misp_event,
    export_pyvis_graph,
    export_sigma_rule,
    export_yara_rule,
)
from ingest import AdvisoryDocument, load_advisory
from ioc_extractor import extract_iocs
from misp_filter import BenignIoCFilter
from stix_builder import build_stix_bundle
from stress_test import run_stress_test

console = Console()

app = typer.Typer(
    name="cti-verify",
    help=(
        "CTI-Verify v3.0 — Explainable Hybrid Framework for Automated IoC & MITRE ATT&CK "
        "Extraction, Verification, Correlation & STIX 2.1 Validation (Mode C Offline CPU)."
    ),
    add_completion=False,
    no_args_is_help=True,
)


def run_pipeline_on_doc(
    doc: AdvisoryDocument,
    output_dir: Optional[Path],
    benign_filter: BenignIoCFilter,
    mapper: AttackMapper,
    ttp_threshold: float = 0.35,
    min_cosine: Optional[float] = None,
    top_k: int = 5,
    soft_flag_shared_infra: bool = True,
    enable_lolrmm_recovery: bool = True,
    llm_baseline: bool = False,
) -> Dict[str, Any]:
    """Execute Stages 1A -> 1B (+ LOLRMM) -> 2A/2B -> 3 -> 4 + all SOC exporters."""
    t0 = time.perf_counter()

    # Stage 1A & 1B
    raw_iocs = extract_iocs(doc)
    verified_iocs, excluded_iocs = benign_filter.filter_iocs(
        raw_iocs,
        soft_flag_shared_infra=soft_flag_shared_infra,
        enable_lolrmm_recovery=enable_lolrmm_recovery,
    )

    # Stage 2A & 2B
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

    # Exporters: Navigator v4.5, PyVis Threat Graph, Sigma YAML, YARA, MISP Event JSON
    nav_out = (output_dir / "navigator_layers" / f"{doc.doc_id}_navigator.json") if output_dir else None
    nav_layer = export_attack_navigator_layer(
        doc_id=doc.doc_id,
        verified_ttps=verified_ttps,
        flagged_ttps=flagged_ttps,
        output_path=nav_out,
    )
    sigma_out = (output_dir / "sigma_rules" / f"{doc.doc_id}_sigma.yml") if output_dir else None
    sigma_yaml = export_sigma_rule(doc.doc_id, verified_iocs, verified_ttps, output_path=sigma_out)

    yara_out = (output_dir / "yara_rules" / f"{doc.doc_id}.yar") if output_dir else None
    yara_text = export_yara_rule(doc.doc_id, verified_iocs, verified_ttps, output_path=yara_out)

    misp_out = (output_dir / "misp_events" / f"{doc.doc_id}_misp.json") if output_dir else None
    misp_event = export_misp_event(
        doc.doc_id, verified_iocs, verified_ttps, excluded_iocs=excluded_iocs, output_path=misp_out
    )

    graph = build_stix_graph(doc.doc_id, verified_iocs, verified_ttps)
    graph_out = (output_dir / "threat_graphs" / f"{doc.doc_id}_graph.html") if output_dir else None
    graph_html = export_pyvis_graph(graph, output_path=graph_out)

    runtime_seconds = round(time.perf_counter() - t0, 4)

    # Stage 3: Evidence-Span Grounding Check & Self-Contained Jinja2 HTML Report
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

    llm_info: Optional[Dict[str, Any]] = run_llm_baseline(doc) if llm_baseline else None
    lolrmm_count = sum(1 for i in verified_iocs if i.get("verdict") == "retained_flagged_dual_use_rmm")

    audit_payload: Dict[str, Any] = {
        "status": "preliminary_proof_of_concept",
        "doc_id": doc.doc_id,
        "source_path": doc.source_path,
        "kb_path": str(mapper.kb_path),
        "lolrmm_path": str(benign_filter.lolrmm_path),
        "verifier": mapper.verifier,
        "ttp_threshold": ttp_threshold,
        "min_cosine": min_cosine,
        "soft_flag_shared_infra": soft_flag_shared_infra,
        "enable_lolrmm_recovery": enable_lolrmm_recovery,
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
            "yara_rule": str(yara_out) if yara_out else None,
            "misp_event": str(misp_out) if misp_out else None,
        },
        **({"llm_baseline": llm_info} if llm_info else {}),
    }

    rows: List[List[Any]] = [["category", "type", "value", "rule_or_gate", "score_or_conf", "reason"]]
    for item in excluded_iocs:
        rows.append(
            [
                "excluded_benign_ioc",
                item["ioc_type"],
                item["value"],
                item.get("warninglist_name", ""),
                item.get("confidence", 1.0),
                item.get("reason", ""),
            ]
        )
    for item in verified_iocs:
        if item.get("verdict") == "retained_flagged_dual_use_rmm":
            rows.append(
                [
                    "recovered_dual_use_rmm",
                    item["ioc_type"],
                    item["value"],
                    item.get("warninglist_name", ""),
                    item.get("confidence", 0.80),
                    item.get("reason", ""),
                ]
            )
    for ttp in flagged_ttps:
        rows.append(
            [
                "flagged_ttp_review",
                ttp.attack_id,
                ttp.name,
                "ttp_confidence_gate",
                ttp.confidence,
                ttp.justification,
            ]
        )
    for qobj in stix_result.quarantined_objects:
        rows.append(
            [
                "quarantined_stix",
                qobj.get("object_type", ""),
                qobj.get("object_id", ""),
                "stix2_validator_gate",
                0.0,
                "; ".join(qobj.get("errors", [])),
            ]
        )

    if output_dir is not None:
        audit_dir = output_dir / "audit_logs"
        audit_dir.mkdir(parents=True, exist_ok=True)
        (audit_dir / f"{doc.doc_id}_audit.json").write_text(json.dumps(audit_payload, indent=2), encoding="utf-8")
        audit_csv_path = audit_dir / f"{doc.doc_id}_audit.csv"
        with audit_csv_path.open("w", newline="", encoding="utf-8") as fh:
            csv.writer(fh).writerows(rows)
        audit_csv_text = audit_csv_path.read_text(encoding="utf-8")
    else:
        buf = io.StringIO()
        csv.writer(buf).writerows(rows)
        audit_csv_text = buf.getvalue()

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
        "yara_text": yara_text,
        "misp_event": misp_event,
        "graph_html": graph_html,
        "html_report": html_report,
        "audit_csv_text": audit_csv_text,
        "grounding_rate": grounding_rate,
        "runtime_seconds": runtime_seconds,
    }


def process_advisory(
    advisory_path: Path,
    output_dir: Path,
    benign_filter: BenignIoCFilter,
    mapper: AttackMapper,
    ttp_threshold: float = 0.35,
    min_cosine: Optional[float] = None,
    top_k: int = 5,
    soft_flag_shared_infra: bool = True,
    enable_lolrmm_recovery: bool = True,
    llm_baseline: bool = False,
) -> Dict[str, Any]:
    doc = load_advisory(advisory_path)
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
        llm_baseline=llm_baseline,
    )["audit"]


def _render_batch_table(results: List[Dict[str, Any]]) -> None:
    table = Table(title="CTI-Verify v3.0 Pipeline Summary (Mode C — Offline CPU)", show_lines=False)
    table.add_column("Advisory", style="bold cyan")
    table.add_column("IoCs Kept", justify="right")
    table.add_column("RMM", justify="right", style="magenta")
    table.add_column("Benign Filt.", justify="right", style="yellow")
    table.add_column("TTPs Ver.", justify="right", style="bold cyan")
    table.add_column("Review", justify="right")
    table.add_column("STIX Errs", justify="right")
    table.add_column("Ground.", justify="right")
    table.add_column("Time", justify="right")

    for res in results:
        c = res["counts"]
        stix_str = "[bold green]0[/bold green]" if c["stix_schema_errors"] == 0 else f"[bold red]{c['stix_schema_errors']}[/bold red]"
        g_val = res["evidence_grounding_rate_pct"]
        g_str = f"[bold green]{g_val:.1f}%[/bold green]" if g_val >= 100.0 else f"[bold red]{g_val:.1f}%[/bold red]"
        table.add_row(
            res["doc_id"],
            str(c["verified_iocs"]),
            str(c.get("lolrmm_recovered_iocs", 0)),
            str(c["excluded_benign_iocs"]),
            str(c["verified_ttps"]),
            str(c["flagged_ttps"]),
            stix_str,
            g_str,
            f"{res['runtime_seconds']:.2f}s",
        )
    console.print(table)


def _init_engines(kb_path: Optional[str], verifier: str) -> tuple[BenignIoCFilter, AttackMapper]:
    eff_verifier = "tfidf" if verifier == "llm" else verifier
    with console.status("[bold cyan]Loading CIRCL MISP Warninglists, LOLRMM & MITRE ATT&CK KB...[/bold cyan]"):
        benign_filter = BenignIoCFilter()
        mapper = AttackMapper(kb_path=kb_path, verifier=eff_verifier)
    console.print(
        f"[green]Ready:[/green] [bold]{len(mapper.techniques)}[/bold] ATT&CK techniques + "
        f"[bold]{len(benign_filter.lolrmm_domains)}[/bold] LOLRMM domains "
        f"(verifier=[bold]{mapper.verifier}[/bold])."
    )
    return benign_filter, mapper


@app.command("analyze")
def cmd_analyze(
    source: Optional[str] = typer.Argument(None, help="Path to PDF/TXT/MD/HTML file or live HTTP/HTTPS URL."),
    url: Optional[str] = typer.Option(None, "--url", help="Live advisory URL."),
    output_dir: Path = typer.Option(_REPO_ROOT / "06_Results_or_Expected_Output", "--output-dir", "-o"),
    kb_path: Optional[str] = typer.Option(None, "--kb-path"),
    verifier: str = typer.Option("tfidf", "--verifier", help="tfidf | minilm | llm"),
    ttp_threshold: float = typer.Option(0.35, "--ttp-threshold"),
    min_cosine: Optional[float] = typer.Option(None, "--min-cosine"),
    top_k: int = typer.Option(5, "--top-k"),
    soft_flag_shared_infra: bool = typer.Option(True, "--soft-flag-shared-infra/--hard-drop-shared-infra"),
    enable_lolrmm: bool = typer.Option(True, "--enable-lolrmm/--disable-lolrmm"),
    llm_baseline: bool = typer.Option(False, "--llm-baseline"),
) -> None:
    """Analyze a single CTI advisory and export STIX 2.1, Navigator v4.5, Sigma, YARA, MISP, Graph & HTML."""
    target = url or source
    if not target:
        console.print("[bold red]Error:[/bold red] Provide a file path or --url https://...")
        raise typer.Exit(code=1)

    console.print(Panel.fit(f"[bold]CTI-Verify Analyze[/bold]\nTarget: [cyan]{target}[/cyan]", border_style="cyan"))
    benign_filter, mapper = _init_engines(kb_path, verifier)
    output_dir.mkdir(parents=True, exist_ok=True)

    with console.status(f"[bold cyan]Running pipeline on {target}...[/bold cyan]"):
        doc = load_advisory(target)
        res = run_pipeline_on_doc(
            doc=doc,
            output_dir=output_dir,
            benign_filter=benign_filter,
            mapper=mapper,
            ttp_threshold=ttp_threshold,
            min_cosine=min_cosine,
            top_k=top_k,
            soft_flag_shared_infra=soft_flag_shared_infra,
            enable_lolrmm_recovery=enable_lolrmm,
            llm_baseline=(llm_baseline or verifier == "llm"),
        )["audit"]

    _render_batch_table([res])
    out = res["outputs"]
    console.print(
        Panel(
            f"[bold]STIX 2.1:[/bold] {out['stix_bundle']}\n"
            f"[bold]ATT&CK Navigator v4.5:[/bold] {out['navigator_layer']}\n"
            f"[bold]Sigma YAML:[/bold] {out['sigma_rule']}\n"
            f"[bold]YARA Rule:[/bold] {out['yara_rule']}\n"
            f"[bold]MISP Event JSON:[/bold] {out['misp_event']}\n"
            f"[bold]Threat Graph HTML:[/bold] {out['threat_graph']}\n"
            f"[bold]HTML Report:[/bold] {out['html_report']}",
            title="Exported SOC Artifacts",
            border_style="green",
        )
    )
    if res["counts"]["stix_schema_errors"] != 0 or res["evidence_grounding_rate_pct"] < 100.0:
        raise typer.Exit(code=1)


@app.command("batch")
def cmd_batch(
    input_dir: Path = typer.Option(_REPO_ROOT / "05_Data_or_Sample_Input" / "advisories", "--input-dir", "-i"),
    output_dir: Path = typer.Option(_REPO_ROOT / "06_Results_or_Expected_Output", "--output-dir", "-o"),
    kb_path: Optional[str] = typer.Option(None, "--kb-path"),
    verifier: str = typer.Option("tfidf", "--verifier"),
    ttp_threshold: float = typer.Option(0.35, "--ttp-threshold"),
    min_cosine: Optional[float] = typer.Option(None, "--min-cosine"),
    top_k: int = typer.Option(5, "--top-k"),
    soft_flag_shared_infra: bool = typer.Option(True, "--soft-flag-shared-infra/--hard-drop-shared-infra"),
    enable_lolrmm: bool = typer.Option(True, "--enable-lolrmm/--disable-lolrmm"),
    llm_baseline: bool = typer.Option(False, "--llm-baseline"),
) -> None:
    """Process an entire directory of CTI advisories in offline batch mode."""
    files = sorted(
        p for p in input_dir.iterdir()
        if p.is_file() and p.suffix.lower() in {".txt", ".md", ".html", ".htm", ".pdf"}
    )
    if not files:
        console.print(f"[bold red]Error:[/bold red] No advisory files found in {input_dir}")
        raise typer.Exit(code=1)

    console.print(Panel.fit(f"[bold]CTI-Verify Batch[/bold]\nInput: [cyan]{input_dir}[/cyan] ({len(files)} files)", border_style="cyan"))
    benign_filter, mapper = _init_engines(kb_path, verifier)
    output_dir.mkdir(parents=True, exist_ok=True)

    summaries: List[Dict[str, Any]] = []
    any_error = False
    for fpath in files:
        with console.status(f"[cyan]Processing {fpath.name}...[/cyan]"):
            res = process_advisory(
                advisory_path=fpath,
                output_dir=output_dir,
                benign_filter=benign_filter,
                mapper=mapper,
                ttp_threshold=ttp_threshold,
                min_cosine=min_cosine,
                top_k=top_k,
                soft_flag_shared_infra=soft_flag_shared_infra,
                enable_lolrmm_recovery=enable_lolrmm,
                llm_baseline=(llm_baseline or verifier == "llm"),
            )
        summaries.append(res)
        if res["counts"]["stix_schema_errors"] != 0 or res["evidence_grounding_rate_pct"] < 100.0:
            any_error = True

    _render_batch_table(summaries)
    if any_error:
        raise typer.Exit(code=1)


@app.command("eval")
def cmd_eval(
    input_dir: Path = typer.Option(_REPO_ROOT / "05_Data_or_Sample_Input" / "advisories", "--input-dir", "-i"),
    output_dir: Path = typer.Option(_REPO_ROOT / "06_Results_or_Expected_Output", "--output-dir", "-o"),
    kb_path: Optional[str] = typer.Option(None, "--kb-path"),
    verifier: str = typer.Option("tfidf", "--verifier"),
    ttp_threshold: float = typer.Option(0.35, "--ttp-threshold"),
    min_cosine: Optional[float] = typer.Option(None, "--min-cosine"),
    top_k: int = typer.Option(5, "--top-k"),
    soft_flag_shared_infra: bool = typer.Option(True, "--soft-flag-shared-infra/--hard-drop-shared-infra"),
    enable_lolrmm: bool = typer.Option(True, "--enable-lolrmm/--disable-lolrmm"),
    ablation: bool = typer.Option(False, "--ablation", help="Run 3-way ablation: B1 vs. TF-IDF vs. MiniLM + Wilcoxon stats."),
    llm_baseline: bool = typer.Option(False, "--llm-baseline"),
) -> None:
    """Run RO3 comparative evaluation (+ optional 3-way semantic ablation & PR curves)."""
    with console.status("[bold cyan]Running RO3 benchmark across paired CISA advisories...[/bold cyan]"):
        summary = evaluate_corpus(
            input_dir=input_dir,
            output_dir=output_dir,
            kb_path=kb_path,
            verifier=verifier,
            ttp_threshold=ttp_threshold,
            min_cosine=min_cosine,
            top_k=top_k,
            soft_flag_shared_infra=soft_flag_shared_infra,
            enable_lolrmm_recovery=enable_lolrmm,
            ablation=ablation,
            run_llm=llm_baseline,
        )

    agg = summary["aggregate"]
    table = Table(
        title=f"RO3 Benchmark Summary ({summary['advisory_count']} advisories, ablation={summary['ablation_enabled']})"
    )
    table.add_column("System", style="bold")
    table.add_column("IoC P", justify="right")
    table.add_column("IoC R", justify="right")
    table.add_column("IoC F1", justify="right")
    table.add_column("IoC FP", justify="right")
    table.add_column("TTP Macro-F1", justify="right")
    table.add_column("STIX Err %", justify="right")
    table.add_column("Ground. %", justify="right")
    table.add_column("Avg Time", justify="right")

    for key, label in [
        ("B1_Regex_Only", "B1 Regex-Only"),
        ("Mode_C_Fast_TFIDF", "[bold cyan]Mode C-Fast (TF-IDF)[/bold cyan]"),
        ("Mode_C_Semantic_MiniLM", "[bold magenta]Mode C-Semantic (MiniLM)[/bold magenta]"),
    ]:
        if key not in agg:
            continue
        s = agg[key]
        table.add_row(
            label,
            f"{s['ioc_precision']:.4f}",
            f"{s['ioc_recall']:.4f}",
            f"{s['ioc_f1']:.4f}",
            str(s["ioc_fp"]),
            f"{s['ttp_macro_f1']:.4f}",
            f"{s['avg_schema_error_rate_pct']:.1f}%",
            f"{s['avg_evidence_grounding_rate_pct']:.1f}%",
            f"{s['avg_runtime_seconds']:.2f}s",
        )
    console.print(table)
    cmp_m = agg["comparison"]
    st = summary["statistical_tests"]
    console.print(
        Panel.fit(
            f"[bold]IoC Precision Gain:[/bold] [green]{cmp_m['ioc_precision_gain_abs_pct']:+.2f} pp[/green] "
            f"(p={st['tfidf_vs_b1_ioc_precision']['p_value']:.4f})  |  "
            f"[bold]FP Reduction:[/bold] [green]{cmp_m['unsupported_ioc_fp_reduction_pct']:.2f}%[/green]  |  "
            f"[bold]LOLRMM Recovered:[/bold] {summary['total_lolrmm_recovered']}\n"
            f"[bold]Charts:[/bold] {summary.get('benchmark_chart', '')}  |  {summary.get('ablation_chart', '')}",
            border_style="green",
        )
    )


@app.command("correlate")
def cmd_correlate(
    stix_dir: Path = typer.Option(_REPO_ROOT / "06_Results_or_Expected_Output" / "stix_bundles", "--stix-dir"),
    output_dir: Path = typer.Option(_REPO_ROOT / "06_Results_or_Expected_Output" / "campaign_correlation", "--output-dir", "-o"),
    min_shared_ttp_freq: int = typer.Option(2, "--min-freq"),
) -> None:
    """Correlate shared CVEs, ATT&CK techniques & infrastructure across all validated STIX bundles."""
    with console.status("[bold cyan]Correlating validated STIX 2.1 bundles...[/bold cyan]"):
        res = correlate_bundles(stix_dir=stix_dir, output_dir=output_dir, min_shared_ttp_freq=min_shared_ttp_freq)
    console.print(
        Panel.fit(
            f"[bold]Cross-Campaign Correlation Complete[/bold]\n"
            f"Advisories: [bold]{res['advisory_count']}[/bold] | "
            f"Shared CVEs: [bold red]{res['shared_cve_count']}[/bold red] | "
            f"Shared TTPs: [bold cyan]{res['shared_ttp_count']}[/bold cyan] | "
            f"Shared IoCs: [bold blue]{res['shared_ioc_count']}[/bold blue]\n"
            f"Graph: {res['outputs']['correlation_graph']}\n"
            f"Heatmap: {res['outputs']['heatmap_navigator']}",
            border_style="cyan",
        )
    )


@app.command("stress-test")
def cmd_stress_test(
    input_dir: Path = typer.Option(_REPO_ROOT / "05_Data_or_Sample_Input" / "advisories", "--input-dir", "-i"),
    output_dir: Path = typer.Option(_REPO_ROOT / "06_Results_or_Expected_Output", "--output-dir", "-o"),
    sample_count: int = typer.Option(6, "--sample-count"),
    noise_count: int = typer.Option(12, "--noise-count"),
    kb_path: Optional[str] = typer.Option(None, "--kb-path"),
) -> None:
    """Inject benign decoys & malformed STIX objects to benchmark B1 vs. CTI-Verify robustness."""
    with console.status("[bold cyan]Running adversarial noise stress test...[/bold cyan]"):
        res = run_stress_test(
            input_dir=input_dir,
            output_dir=output_dir,
            sample_count=sample_count,
            noise_per_advisory=noise_count,
            kb_path=kb_path,
        )
    b1 = res["aggregate"]["B1_Regex_Only"]
    hyb = res["aggregate"]["CTI_Verify"]
    table = Table(title=f"Adversarial Stress Test ({res['advisories_tested']} advisories × {res['noise_per_advisory']} decoys)")
    table.add_column("System", style="bold")
    table.add_column("FP Injection Rate", justify="right")
    table.add_column("TP Preservation", justify="right")
    table.add_column("STIX Rejection Rate", justify="right")
    table.add_column("Final STIX Err Rate", justify="right")
    table.add_row(
        "B1 Regex-Only",
        f"{b1['avg_fp_injection_rate_pct']:.1f}%",
        f"{b1['avg_tp_preservation_pct']:.1f}%",
        f"{b1['avg_schema_rejection_rate_pct']:.1f}%",
        f"{b1['avg_final_stix_error_rate_pct']:.1f}%",
    )
    table.add_row(
        "[bold cyan]CTI-Verify v3.0[/bold cyan]",
        f"[bold green]{hyb['avg_fp_injection_rate_pct']:.1f}%[/bold green]",
        f"[bold green]{hyb['avg_tp_preservation_pct']:.1f}%[/bold green]",
        f"[bold green]{hyb['avg_schema_rejection_rate_pct']:.1f}%[/bold green]",
        f"[bold green]{hyb['avg_final_stix_error_rate_pct']:.1f}%[/bold green]",
    )
    console.print(table)
    console.print(f"[green]Saved:[/green] {res['chart_path']}")


@app.command("fetch")
def cmd_fetch(
    force: bool = typer.Option(False, "--force"),
    skip_kb: bool = typer.Option(False, "--skip-kb"),
    skip_advisories: bool = typer.Option(False, "--skip-advisories"),
    target_count: int = typer.Option(17, "--target-count"),
) -> None:
    """Download MITRE ATT&CK KB, LOLRMM catalog, and paired public CISA advisories."""
    fetch_script = _REPO_ROOT / "05_Data_or_Sample_Input" / "fetch_data.py"
    cmd = [sys.executable, str(fetch_script), "--target-count", str(target_count)]
    if force:
        cmd.append("--force")
    if skip_kb:
        cmd.append("--skip-kb")
    if skip_advisories:
        cmd.append("--skip-advisories")
    proc = subprocess.run(cmd, check=False)
    if proc.returncode != 0:
        raise typer.Exit(code=proc.returncode)


@app.command("ui")
def cmd_ui(port: int = typer.Option(8501, "--port")) -> None:
    """Launch the interactive 6-tab Streamlit SOC Analyst Workbench."""
    app_script = _THIS_DIR / "app.py"
    console.print(Panel.fit(f"[bold]Launching CTI-Verify v3.0 Workbench[/bold]\nURL: [cyan]http://localhost:{port}[/cyan]", border_style="cyan"))
    proc = subprocess.run(
        [sys.executable, "-m", "streamlit", "run", str(app_script), "--server.port", str(port)],
        check=False,
    )
    raise typer.Exit(code=proc.returncode)


def entrypoint() -> None:
    app()


if __name__ == "__main__":
    entrypoint()
