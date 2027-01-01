"""CTI-Verify installable CLI (`typer` + `rich`) — Mode C Offline CPU Default.

Subcommands:
  cti-verify analyze <file_or_url>   Analyze any PDF, TXT, MD, HTML, or live URL
  cti-verify batch                   Process an entire advisory directory
  cti-verify eval                    Run RO3 B1 vs. Proposed Hybrid benchmark + PNG chart
  cti-verify fetch                   Download ATT&CK Enterprise KB + paired CISA advisories
  cti-verify ui                      Launch interactive Streamlit SOC Analyst Workbench
"""

from __future__ import annotations

import csv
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
from evaluate import evaluate_corpus
from explainer import render_html_report
from exporters import (
    build_stix_graph,
    export_attack_navigator_layer,
    export_pyvis_graph,
)
from ingest import AdvisoryDocument, load_advisory
from ioc_extractor import extract_iocs
from misp_filter import BenignIoCFilter
from stix_builder import build_stix_bundle

console = Console()

app = typer.Typer(
    name="cti-verify",
    help=(
        "CTI-Verify — Explainable Hybrid Framework for Automated IoC & MITRE ATT&CK "
        "Extraction, Verification & STIX 2.1 Validation (Mode C Offline CPU Default)."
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
    min_cosine: float = 0.25,
    top_k: int = 5,
    soft_flag_shared_infra: bool = True,
    llm_baseline: bool = False,
) -> Dict[str, Any]:
    """Execute full Stages 1A -> 1B -> 2A/2B -> 3 -> 4 + Navigator + Graph on `doc`."""
    t0 = time.perf_counter()

    # Stage 1A & 1B
    raw_iocs = extract_iocs(doc)
    verified_iocs, excluded_iocs = benign_filter.filter_iocs(
        raw_iocs, soft_flag_shared_infra=soft_flag_shared_infra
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

    # Exporters: MITRE ATT&CK Navigator v4.5 Layer JSON + Offline PyVis Threat Graph
    nav_out = (output_dir / "navigator_layers" / f"{doc.doc_id}_navigator.json") if output_dir else None
    nav_layer = export_attack_navigator_layer(
        doc_id=doc.doc_id,
        verified_ttps=verified_ttps,
        flagged_ttps=flagged_ttps,
        output_path=nav_out,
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

    audit_payload: Dict[str, Any] = {
        "status": "preliminary_proof_of_concept",
        "doc_id": doc.doc_id,
        "source_path": doc.source_path,
        "kb_path": str(mapper.kb_path),
        "verifier": mapper.verifier,
        "ttp_threshold": ttp_threshold,
        "min_cosine": min_cosine,
        "soft_flag_shared_infra": soft_flag_shared_infra,
        "runtime_seconds": runtime_seconds,
        "evidence_grounding_rate_pct": grounding_rate,
        "grounding_errors": grounding_errors,
        "counts": {
            "raw_iocs": len(raw_iocs),
            "verified_iocs": len(verified_iocs),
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
        },
        **({"llm_baseline": llm_info} if llm_info else {}),
    }

    audit_csv_text = ""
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
        (audit_dir / f"{doc.doc_id}_audit.json").write_text(
            json.dumps(audit_payload, indent=2), encoding="utf-8"
        )
        audit_csv_path = audit_dir / f"{doc.doc_id}_audit.csv"
        with audit_csv_path.open("w", newline="", encoding="utf-8") as fh:
            writer = csv.writer(fh)
            writer.writerows(rows)
        audit_csv_text = audit_csv_path.read_text(encoding="utf-8")
    else:
        import io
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
    min_cosine: float = 0.25,
    top_k: int = 5,
    soft_flag_shared_infra: bool = True,
    llm_baseline: bool = False,
) -> Dict[str, Any]:
    """Compatibility wrapper returning the audit payload dict."""
    doc = load_advisory(advisory_path)
    bundle = run_pipeline_on_doc(
        doc=doc,
        output_dir=output_dir,
        benign_filter=benign_filter,
        mapper=mapper,
        ttp_threshold=ttp_threshold,
        min_cosine=min_cosine,
        top_k=top_k,
        soft_flag_shared_infra=soft_flag_shared_infra,
        llm_baseline=llm_baseline,
    )
    return bundle["audit"]


def _render_batch_table(results: List[Dict[str, Any]]) -> None:
    table = Table(title="CTI-Verify Pipeline Summary (Mode C — Offline CPU)", show_lines=False)
    table.add_column("Advisory", style="bold cyan")
    table.add_column("IoCs Kept", justify="right")
    table.add_column("Benign Filtered", justify="right", style="yellow")
    table.add_column("TTPs Verified", justify="right", style="bold cyan")
    table.add_column("Review", justify="right")
    table.add_column("STIX Errs", justify="right")
    table.add_column("Grounding", justify="right")
    table.add_column("Runtime", justify="right")

    for res in results:
        c = res["counts"]
        stix_str = "[bold green]0[/bold green]" if c["stix_schema_errors"] == 0 else f"[bold red]{c['stix_schema_errors']}[/bold red]"
        g_val = res["evidence_grounding_rate_pct"]
        g_str = f"[bold green]{g_val:.1f}%[/bold green]" if g_val >= 100.0 else f"[bold red]{g_val:.1f}%[/bold red]"
        table.add_row(
            res["doc_id"],
            str(c["verified_iocs"]),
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
    with console.status("[bold cyan]Loading CIRCL MISP Warninglists & MITRE ATT&CK KB...[/bold cyan]"):
        benign_filter = BenignIoCFilter()
        mapper = AttackMapper(kb_path=kb_path, verifier=eff_verifier)
    console.print(
        f"[green]Ready:[/green] Loaded [bold]{len(mapper.techniques)}[/bold] ATT&CK techniques "
        f"from [dim]{mapper.kb_path.name}[/dim] (verifier=[bold]{mapper.verifier}[/bold])."
    )
    return benign_filter, mapper


@app.command("analyze")
def cmd_analyze(
    source: Optional[str] = typer.Argument(None, help="Path to PDF/TXT/MD/HTML file or live HTTP/HTTPS URL."),
    url: Optional[str] = typer.Option(None, "--url", help="Live advisory URL (alternative to positional source)."),
    output_dir: Path = typer.Option(
        _REPO_ROOT / "06_Results_or_Expected_Output",
        "--output-dir",
        "-o",
        help="Output directory for STIX 2.1, Navigator layer, Threat Graph, HTML & audit logs.",
    ),
    kb_path: Optional[str] = typer.Option(None, "--kb-path", help="Optional path to enterprise-attack.json."),
    verifier: str = typer.Option("tfidf", "--verifier", help="Stage 2B verifier: tfidf | minilm | llm."),
    ttp_threshold: float = typer.Option(0.35, "--ttp-threshold", help="Combined confidence threshold."),
    min_cosine: float = typer.Option(0.25, "--min-cosine", help="Minimum cosine floor for implicit TTPs."),
    top_k: int = typer.Option(5, "--top-k", help="BM25 top-k candidates per sentence."),
    soft_flag_shared_infra: bool = typer.Option(
        True,
        "--soft-flag-shared-infra/--hard-drop-shared-infra",
        help="Retain & annotate shared VPN/cloud/CDN IPs instead of hard-dropping them.",
    ),
    llm_baseline: bool = typer.Option(False, "--llm-baseline", help="Invoke optional pluggable zero-shot LLM hook."),
) -> None:
    """Analyze a single CTI advisory (PDF, TXT, MD, HTML, or live URL)."""
    target = url or source
    if not target:
        console.print("[bold red]Error:[/bold red] Provide a file path or --url https://...")
        raise typer.Exit(code=1)

    console.print(Panel.fit(f"[bold]CTI-Verify Analyze[/bold]\nTarget: [cyan]{target}[/cyan]", border_style="cyan"))
    benign_filter, mapper = _init_engines(kb_path, verifier)
    output_dir.mkdir(parents=True, exist_ok=True)

    with console.status(f"[bold cyan]Running 4-stage pipeline on {target}...[/bold cyan]"):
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
            llm_baseline=(llm_baseline or verifier == "llm"),
        )["audit"]

    _render_batch_table([res])
    out = res["outputs"]
    console.print(
        Panel(
            f"[bold]STIX 2.1 Bundle:[/bold] {out['stix_bundle']}\n"
            f"[bold]ATT&CK Navigator v4.5:[/bold] {out['navigator_layer']}\n"
            f"[bold]Interactive Threat Graph:[/bold] {out['threat_graph']}\n"
            f"[bold]Explainable HTML Report:[/bold] {out['html_report']}",
            title="Exported Artifacts",
            border_style="green",
        )
    )
    if res["counts"]["stix_schema_errors"] != 0 or res["evidence_grounding_rate_pct"] < 100.0:
        raise typer.Exit(code=1)


@app.command("batch")
def cmd_batch(
    input_dir: Path = typer.Option(
        _REPO_ROOT / "05_Data_or_Sample_Input" / "advisories",
        "--input-dir",
        "-i",
        help="Directory containing advisory files (*.txt, *.md, *.html, *.pdf).",
    ),
    output_dir: Path = typer.Option(
        _REPO_ROOT / "06_Results_or_Expected_Output",
        "--output-dir",
        "-o",
        help="Output directory for STIX bundles, Navigator layers, graphs, HTML & audit logs.",
    ),
    kb_path: Optional[str] = typer.Option(None, "--kb-path", help="Optional path to enterprise-attack.json."),
    verifier: str = typer.Option("tfidf", "--verifier", help="Stage 2B verifier: tfidf | minilm | llm."),
    ttp_threshold: float = typer.Option(0.35, "--ttp-threshold"),
    min_cosine: float = typer.Option(0.25, "--min-cosine"),
    top_k: int = typer.Option(5, "--top-k"),
    soft_flag_shared_infra: bool = typer.Option(
        True, "--soft-flag-shared-infra/--hard-drop-shared-infra"
    ),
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

    console.print(
        Panel.fit(
            f"[bold]CTI-Verify Batch[/bold]\nInput: [cyan]{input_dir}[/cyan] ({len(files)} files)",
            border_style="cyan",
        )
    )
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
    input_dir: Path = typer.Option(
        _REPO_ROOT / "05_Data_or_Sample_Input" / "advisories",
        "--input-dir",
        "-i",
        help="Directory with paired .txt + _stix.json advisory files.",
    ),
    output_dir: Path = typer.Option(
        _REPO_ROOT / "06_Results_or_Expected_Output",
        "--output-dir",
        "-o",
        help="Output directory for evaluation_summary.json/csv and benchmark_comparison.png.",
    ),
    kb_path: Optional[str] = typer.Option(None, "--kb-path"),
    verifier: str = typer.Option("tfidf", "--verifier"),
    ttp_threshold: float = typer.Option(0.35, "--ttp-threshold"),
    min_cosine: float = typer.Option(0.25, "--min-cosine"),
    top_k: int = typer.Option(5, "--top-k"),
    soft_flag_shared_infra: bool = typer.Option(
        True, "--soft-flag-shared-infra/--hard-drop-shared-infra"
    ),
    llm_baseline: bool = typer.Option(False, "--llm-baseline", help="Attempt optional B2 zero-shot LLM baseline."),
) -> None:
    """Run RO3 comparative evaluation (B1 Regex-Only vs. Proposed Hybrid + PNG chart)."""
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
            run_llm=llm_baseline,
        )

    b1 = summary["aggregate"]["B1_Regex_Only"]
    hyb = summary["aggregate"]["Proposed_Hybrid"]
    cmp_m = summary["aggregate"]["comparison"]

    table = Table(
        title=f"RO3 Benchmark Summary ({summary['advisory_count']} advisories, status={summary['status']})"
    )
    table.add_column("System", style="bold")
    table.add_column("IoC P", justify="right")
    table.add_column("IoC R", justify="right")
    table.add_column("IoC F1", justify="right")
    table.add_column("IoC FP", justify="right")
    table.add_column("TTP Macro-F1", justify="right")
    table.add_column("STIX Err %", justify="right")
    table.add_column("Grounding %", justify="right")
    table.add_column("Avg Time", justify="right")

    table.add_row(
        "B1 Regex-Only",
        f"{b1['ioc_precision']:.4f}",
        f"{b1['ioc_recall']:.4f}",
        f"{b1['ioc_f1']:.4f}",
        str(b1["ioc_fp"]),
        f"{b1['ttp_macro_f1']:.4f}",
        f"{b1['avg_schema_error_rate_pct']:.1f}%",
        f"{b1['avg_evidence_grounding_rate_pct']:.1f}%",
        f"{b1['avg_runtime_seconds']:.2f}s",
    )
    table.add_row(
        "[bold cyan]Proposed Hybrid[/bold cyan]",
        f"[bold green]{hyb['ioc_precision']:.4f}[/bold green]",
        f"{hyb['ioc_recall']:.4f}",
        f"[bold green]{hyb['ioc_f1']:.4f}[/bold green]",
        f"[bold green]{hyb['ioc_fp']}[/bold green]",
        f"[bold green]{hyb['ttp_macro_f1']:.4f}[/bold green]",
        f"[bold green]{hyb['avg_schema_error_rate_pct']:.1f}%[/bold green]",
        f"[bold green]{hyb['avg_evidence_grounding_rate_pct']:.1f}%[/bold green]",
        f"{hyb['avg_runtime_seconds']:.2f}s",
    )
    console.print(table)
    console.print(
        Panel.fit(
            f"[bold]IoC Precision Gain:[/bold] [green]{cmp_m['ioc_precision_gain_abs_pct']:+.2f} pp[/green]  |  "
            f"[bold]Unsupported-IoC FP Reduction:[/bold] [green]{cmp_m['unsupported_ioc_fp_reduction_pct']:.2f}%[/green]  |  "
            f"[bold]Chart:[/bold] {summary.get('benchmark_chart', '')}",
            border_style="green",
        )
    )


@app.command("fetch")
def cmd_fetch(
    force: bool = typer.Option(False, "--force", help="Re-download files even if cached."),
    skip_kb: bool = typer.Option(False, "--skip-kb", help="Skip enterprise-attack.json download."),
    skip_advisories: bool = typer.Option(False, "--skip-advisories", help="Skip CISA advisory downloads."),
) -> None:
    """Download MITRE ATT&CK Enterprise STIX KB and paired public CISA advisories."""
    fetch_script = _REPO_ROOT / "05_Data_or_Sample_Input" / "fetch_data.py"
    cmd = [sys.executable, str(fetch_script)]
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
def cmd_ui(
    port: int = typer.Option(8501, "--port", help="Local Streamlit server port."),
) -> None:
    """Launch the interactive local Streamlit SOC Analyst Workbench."""
    app_script = _THIS_DIR / "app.py"
    console.print(
        Panel.fit(
            f"[bold]Launching CTI-Verify Analyst Workbench[/bold]\n"
            f"URL: [cyan]http://localhost:{port}[/cyan]\n"
            f"Press Ctrl+C to stop.",
            border_style="cyan",
        )
    )
    proc = subprocess.run(
        [sys.executable, "-m", "streamlit", "run", str(app_script), "--server.port", str(port)],
        check=False,
    )
    raise typer.Exit(code=proc.returncode)


def entrypoint() -> None:
    """Console script entry registered via `pyproject.toml` (`cti-verify`)."""
    app()


if __name__ == "__main__":
    entrypoint()
