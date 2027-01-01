"""CTI-Verify — Interactive Local Streamlit SOC Analyst Workbench (`cti-verify ui`).

Reuses:
- `streamlit` for interactive dashboard layout & 1-click exports
- `plotly` for tactic coverage & RO3 benchmark comparison charts
- `pyvis` (via `exporters.py`) for embedded offline STIX 2.1 threat graphs
"""

from __future__ import annotations

import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st
import streamlit.components.v1 as components

_THIS_DIR = Path(__file__).resolve().parent
_REPO_ROOT = _THIS_DIR.parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

from attack_mapper import AttackMapper
from cli import run_pipeline_on_doc
from explainer import build_highlighted_html
from ingest import load_advisory, load_pdf_bytes, load_raw_text
from misp_filter import BenignIoCFilter

ADVISORIES_DIR = _REPO_ROOT / "05_Data_or_Sample_Input" / "advisories"
RESULTS_DIR = _REPO_ROOT / "06_Results_or_Expected_Output"

st.set_page_config(
    page_title="CTI-Verify — SOC Analyst Workbench",
    page_icon="🛡️",
    layout="wide",
)


@st.cache_resource(show_spinner="Loading CIRCL MISP Warninglists & MITRE ATT&CK Enterprise KB...")
def _load_engines() -> tuple[BenignIoCFilter, AttackMapper]:
    return BenignIoCFilter(), AttackMapper(verifier="tfidf")


def _list_preloaded_advisories() -> List[Path]:
    if not ADVISORIES_DIR.exists():
        return []
    return sorted(p for p in ADVISORIES_DIR.glob("*.txt") if p.is_file())


def _render_evidence_css() -> str:
    return """
    <style>
      .cti-src-box {
        white-space: pre-wrap;
        font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
        font-size: 0.82rem;
        line-height: 1.6;
        background: #f8fafc;
        border: 1px solid #cbd5e1;
        border-radius: 8px;
        padding: 14px;
        max-height: 460px;
        overflow-y: auto;
        color: #0f172a;
      }
      mark.hl-ioc { background: #dbeafe; color: #1e40af; padding: 1px 4px; border-radius: 4px; font-weight: 600; }
      mark.hl-ttp { background: #ccfbf1; color: #115e59; padding: 1px 4px; border-radius: 4px; }
      mark.hl-benign { background: #fef3c7; color: #92400e; padding: 1px 4px; border-radius: 4px; text-decoration: line-through; }
    </style>
    """


def main() -> None:
    st.title("CTI-Verify — Explainable Hybrid CTI Analyst Workbench")
    st.caption(
        "Mode C (Offline CPU Default) | OASIS STIX 2.1 + MITRE ATT&CK Enterprise + "
        "CIRCL MISP Warninglists | IDB30102 Group O"
    )

    benign_filter, mapper = _load_engines()

    # --- Sidebar Controls ---
    with st.sidebar:
        st.header("Analysis Input")
        input_mode = st.radio(
            "Source Type",
            [
                "Preloaded CISA Advisories",
                "Upload PDF or TXT",
                "Paste Raw Text",
                "Fetch Live URL",
            ],
        )

        selected_file: Path | None = None
        uploaded_file = None
        pasted_text = ""
        live_url = ""

        if input_mode == "Preloaded CISA Advisories":
            advs = _list_preloaded_advisories()
            if advs:
                selected_file = st.selectbox(
                    "Select Advisory",
                    options=advs,
                    format_func=lambda p: p.stem,
                )
            else:
                st.warning("No preloaded advisories found. Run `cti-verify fetch`.")
        elif input_mode == "Upload PDF or TXT":
            uploaded_file = st.file_uploader("Upload report (.pdf, .txt, .md, .html)", type=["pdf", "txt", "md", "html"])
        elif input_mode == "Paste Raw Text":
            pasted_text = st.text_area("Paste CTI report text", height=180, placeholder="Threat actors deployed ransomware...")
        else:
            live_url = st.text_input("Advisory URL", placeholder="https://www.cisa.gov/news-events/cybersecurity-advisories/aa26-293a")

        st.divider()
        st.header("Verification Controls")
        ttp_threshold = st.slider("TTP Confidence Threshold", min_value=0.15, max_value=0.80, value=0.35, step=0.05)
        min_cosine = st.slider("Cosine Floor (Implicit TTPs)", min_value=0.05, max_value=0.60, value=0.25, step=0.05)
        soft_flag = st.toggle("Soft-Flag Shared VPN/Cloud IPs", value=True, help="Retain & annotate shared VPS/VPN/cloud IPs instead of hard-dropping them.")
        run_btn = st.button("Run Analysis", type="primary", use_container_width=True)

    # Trigger analysis on click (or initial default load if preloaded advisory exists)
    if run_btn or ("cti_result" not in st.session_state and selected_file is not None):
        doc = None
        try:
            if input_mode == "Preloaded CISA Advisories" and selected_file is not None:
                doc = load_advisory(selected_file)
            elif input_mode == "Upload PDF or TXT" and uploaded_file is not None:
                raw_bytes = uploaded_file.read()
                stem = Path(uploaded_file.name).stem
                if uploaded_file.name.lower().endswith(".pdf"):
                    doc = load_pdf_bytes(raw_bytes, doc_id=stem, source_path=uploaded_file.name)
                else:
                    doc = load_raw_text(raw_bytes.decode("utf-8", errors="replace"), doc_id=stem, source_path=uploaded_file.name)
            elif input_mode == "Paste Raw Text" and pasted_text.strip():
                doc = load_raw_text(pasted_text, doc_id="pasted_advisory", source_path="<pasted_text>")
            elif input_mode == "Fetch Live URL" and live_url.strip():
                doc = load_advisory(live_url.strip())
            elif run_btn:
                st.sidebar.error("Please provide an input document, text, or URL.")
        except Exception as exc:
            st.error(f"Failed to ingest source: {exc}")

        if doc is not None:
            with st.spinner(f"Analyzing {doc.doc_id} (Stages 1A → 1B → 2A/2B → 3 → 4)..."):
                st.session_state["cti_result"] = run_pipeline_on_doc(
                    doc=doc,
                    output_dir=None,  # Keep interactive experiments ephemeral; exports via download buttons
                    benign_filter=benign_filter,
                    mapper=mapper,
                    ttp_threshold=ttp_threshold,
                    min_cosine=min_cosine,
                    soft_flag_shared_infra=soft_flag,
                )

    result: Dict[str, Any] | None = st.session_state.get("cti_result")
    if result is None:
        st.info("Choose an advisory source in the sidebar and click **Run Analysis**.")
        return

    audit = result["audit"]
    counts = audit["counts"]
    verified_iocs = result["verified_iocs"]
    excluded_iocs = result["excluded_iocs"]
    verified_ttps = result["verified_ttps"]
    flagged_ttps = result["flagged_ttps"]

    # --- Top KPI Row ---
    k1, k2, k3, k4, k5, k6 = st.columns(6)
    k1.metric("Verified IoCs", counts["verified_iocs"])
    k2.metric("Benign Filtered", counts["excluded_benign_iocs"])
    k3.metric("Verified TTPs", counts["verified_ttps"], f"{counts['flagged_ttps']} review", delta_color="off")
    k4.metric("STIX 2.1 Validation", f"{counts['stix_schema_errors']} errors")
    k5.metric("Evidence Grounding", f"{audit['evidence_grounding_rate_pct']:.1f}%")
    k6.metric("Runtime", f"{audit['runtime_seconds']:.2f}s")

    tab1, tab2, tab3, tab4 = st.tabs(
        [
            "Highlighted Evidence & Audit",
            "Interactive STIX Threat Graph",
            "ATT&CK Coverage & Exports",
            "Baseline Benchmark (RO3)",
        ]
    )

    # --- Tab 1: Highlighted Evidence & Audit ---
    with tab1:
        st.subheader(f"Source Advisory: {audit['doc_id']}")
        col_a, col_b, col_c = st.columns(3)
        show_ioc = col_a.checkbox("Highlight Verified IoCs (blue)", value=True)
        show_ttp = col_b.checkbox("Highlight Verified TTPs (teal)", value=True)
        show_benign = col_c.checkbox("Highlight Benign Filtered (amber)", value=True)

        hl_html = build_highlighted_html(
            result["doc"].raw_text,
            verified_iocs=verified_iocs if show_ioc else [],
            excluded_iocs=excluded_iocs if show_benign else [],
            verified_ttps=verified_ttps if show_ttp else [],
        )
        st.markdown(_render_evidence_css() + f'<div class="cti-src-box">{hl_html}</div>', unsafe_allow_html=True)

        st.markdown("#### Verified IoCs")
        q_ioc = st.text_input("Search Verified IoCs", key="q_ioc", placeholder="Filter by IP, domain, hash, CVE...")
        if verified_iocs:
            df_ioc = pd.DataFrame(
                [
                    {
                        "Type": i["ioc_type"].upper(),
                        "Value": i["value"],
                        "Verdict": i.get("verdict", "retained"),
                        "Confidence": i.get("confidence", 1.0),
                        "Span": f"[{i['start_char']}, {i['end_char']}]",
                        "Warninglist Note": i.get("warninglist_name") or "—",
                    }
                    for i in verified_iocs
                ]
            )
            if q_ioc:
                mask = df_ioc.astype(str).apply(lambda col: col.str.contains(q_ioc, case=False, na=False)).any(axis=1)
                df_ioc = df_ioc[mask]
            st.dataframe(df_ioc, use_container_width=True, hide_index=True)
        else:
            st.info("No verified IoCs retained.")

        st.markdown("#### Verified MITRE ATT&CK Techniques")
        q_ttp = st.text_input("Search Verified TTPs", key="q_ttp", placeholder="Filter by T-ID, name, tactic...")
        if verified_ttps:
            df_ttp = pd.DataFrame(
                [
                    {
                        "ID": t.attack_id,
                        "Name": t.name,
                        "Tactic(s)": t.tactic,
                        "Method": t.match_method,
                        "Confidence": t.confidence,
                        "Span": f"[{t.start_char}, {t.end_char}]",
                        "Justification": t.justification,
                    }
                    for t in verified_ttps
                ]
            )
            if q_ttp:
                mask = df_ttp.astype(str).apply(lambda col: col.str.contains(q_ttp, case=False, na=False)).any(axis=1)
                df_ttp = df_ttp[mask]
            st.dataframe(df_ttp, use_container_width=True, hide_index=True)

        st.markdown("#### Quarantined Benign IoCs (MISP Warninglists)")
        if excluded_iocs:
            df_exc = pd.DataFrame(
                [
                    {
                        "Type": i["ioc_type"].upper(),
                        "Value": i["value"],
                        "Warninglist / Filter": i.get("warninglist_name", ""),
                        "Reason": i.get("reason", ""),
                    }
                    for i in excluded_iocs
                ]
            )
            st.dataframe(df_exc, use_container_width=True, hide_index=True)
        else:
            st.caption("No benign IoCs excluded for this advisory.")

        with st.expander(f"Needs Analyst Review — Flagged TTPs ({len(flagged_ttps)})", expanded=False):
            if flagged_ttps:
                df_flg = pd.DataFrame(
                    [
                        {
                            "ID": t.attack_id,
                            "Name": t.name,
                            "Tactic(s)": t.tactic,
                            "Score": t.confidence,
                            "Cosine": t.semantic_score,
                            "Rationale": t.justification,
                        }
                        for t in flagged_ttps[:100]
                    ]
                )
                st.dataframe(df_flg, use_container_width=True, hide_index=True)

    # --- Tab 2: Interactive STIX Threat Graph ---
    with tab2:
        st.subheader("Interactive STIX 2.1 Relationship Graph (Offline PyVis)")
        st.caption(
            "Dark Navy: Report | Blue: Verified IoCs | Indigo: Soft-Flagged Shared VPS/VPN/Cloud IPs | "
            "Teal Diamond: Verified ATT&CK TTPs | Purple Hexagon: Tactics"
        )
        components.html(result["graph_html"], height=600, scrolling=True)

    # --- Tab 3: ATT&CK Coverage & Exports ---
    with tab3:
        st.subheader("MITRE ATT&CK Tactic Breakdown & 1-Click Exports")
        tactic_counts: Counter[str] = Counter()
        for t in verified_ttps:
            for tac in [x.strip() for x in t.tactic.split(",") if x.strip()]:
                tactic_counts[tac] += 1

        if tactic_counts:
            df_tac = pd.DataFrame(
                [{"Tactic": k, "Techniques": v} for k, v in tactic_counts.most_common()]
            )
            fig_tac = px.bar(
                df_tac,
                x="Techniques",
                y="Tactic",
                orientation="h",
                color="Techniques",
                color_continuous_scale="Teal",
                title=f"ATT&CK Tactic Coverage — {audit['doc_id']}",
            )
            fig_tac.update_layout(yaxis={"categoryorder": "total ascending"}, height=400)
            st.plotly_chart(fig_tac, use_container_width=True)
        else:
            st.info("No verified ATT&CK tactics to plot.")

        st.markdown("#### 1-Click Export Downloads")
        d1, d2, d3, d4 = st.columns(4)
        stix_bytes = json.dumps(result["stix_result"].bundle_dict, indent=2).encode("utf-8")
        nav_bytes = json.dumps(result["navigator_layer"], indent=2).encode("utf-8")
        html_bytes = result["html_report"].encode("utf-8")
        csv_bytes = result["audit_csv_text"].encode("utf-8")

        d1.download_button(
            "Validated STIX 2.1 JSON",
            data=stix_bytes,
            file_name=f"{audit['doc_id']}_stix21.json",
            mime="application/json",
            use_container_width=True,
        )
        d2.download_button(
            "ATT&CK Navigator v4.5 JSON",
            data=nav_bytes,
            file_name=f"{audit['doc_id']}_navigator.json",
            mime="application/json",
            use_container_width=True,
        )
        d3.download_button(
            "Explainable HTML Report",
            data=html_bytes,
            file_name=f"{audit['doc_id']}_report.html",
            mime="text/html",
            use_container_width=True,
        )
        d4.download_button(
            "Audit Log CSV",
            data=csv_bytes,
            file_name=f"{audit['doc_id']}_audit.csv",
            mime="text/csv",
            use_container_width=True,
        )

    # --- Tab 4: Baseline Benchmark (RO3) ---
    with tab4:
        st.subheader("RO3 Comparative Benchmark — B1 Regex-Only vs. Proposed Hybrid")
        eval_file = RESULTS_DIR / "evaluation_summary.json"
        if not eval_file.exists():
            st.warning("No `evaluation_summary.json` found. Run `cti-verify eval` first.")
            return

        eval_data = json.loads(eval_file.read_text(encoding="utf-8"))
        b1 = eval_data["aggregate"]["B1_Regex_Only"]
        hyb = eval_data["aggregate"]["Proposed_Hybrid"]
        cmp_m = eval_data["aggregate"]["comparison"]

        c1, c2, c3 = st.columns(3)
        c1.metric("IoC Precision Gain", f"{cmp_m['ioc_precision_gain_abs_pct']:+.2f} pp")
        c2.metric("Unsupported-IoC FP Reduction", f"{cmp_m['unsupported_ioc_fp_reduction_pct']:.2f}%")
        c3.metric("Advisories Benchmarked", eval_data.get("advisory_count", 0))

        metrics = ["IoC Precision", "IoC Recall", "IoC F1", "TTP Macro-F1", "Evidence Grounding"]
        b1_scores = [
            b1["ioc_precision"] * 100,
            b1["ioc_recall"] * 100,
            b1["ioc_f1"] * 100,
            b1["ttp_macro_f1"] * 100,
            b1["avg_evidence_grounding_rate_pct"],
        ]
        hyb_scores = [
            hyb["ioc_precision"] * 100,
            hyb["ioc_recall"] * 100,
            hyb["ioc_f1"] * 100,
            hyb["ttp_macro_f1"] * 100,
            hyb["avg_evidence_grounding_rate_pct"],
        ]

        fig_cmp = go.Figure(
            data=[
                go.Bar(name="B1: Regex-Only", x=metrics, y=b1_scores, marker_color="#94a3b8"),
                go.Bar(name="Proposed: CTI-Verify Hybrid", x=metrics, y=hyb_scores, marker_color="#0d9488"),
            ]
        )
        fig_cmp.update_layout(
            barmode="group",
            yaxis_title="Score (%)",
            yaxis_range=[0, 110],
            title="Quality & Grounding Comparison (%)",
            height=420,
        )
        st.plotly_chart(fig_cmp, use_container_width=True)

        fig_err = go.Figure(
            data=[
                go.Bar(
                    name="B1: Regex-Only",
                    x=["Unsupported-IoC FPs", "STIX 2.1 Error Rate (%)"],
                    y=[b1["ioc_fp"], b1["avg_schema_error_rate_pct"]],
                    marker_color="#f59e0b",
                ),
                go.Bar(
                    name="Proposed: CTI-Verify Hybrid",
                    x=["Unsupported-IoC FPs", "STIX 2.1 Error Rate (%)"],
                    y=[hyb["ioc_fp"], hyb["avg_schema_error_rate_pct"]],
                    marker_color="#15803d",
                ),
            ]
        )
        fig_err.update_layout(
            barmode="group",
            yaxis_title="Count / Error Rate (%)",
            title="False Positives & Schema Error Rate (Lower = Better)",
            height=360,
        )
        st.plotly_chart(fig_err, use_container_width=True)


if __name__ == "__main__":
    main()
