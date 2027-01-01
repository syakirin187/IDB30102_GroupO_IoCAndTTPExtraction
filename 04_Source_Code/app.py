"""CTI-Verify v3.0 — 6-Tab Interactive Local Streamlit SOC Analyst Workbench (`cti-verify ui`)."""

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
from stress_test import run_stress_test

ADVISORIES_DIR = _REPO_ROOT / "05_Data_or_Sample_Input" / "advisories"
RESULTS_DIR = _REPO_ROOT / "06_Results_or_Expected_Output"

st.set_page_config(
    page_title="CTI-Verify v3.0 — SOC Analyst Workbench",
    page_icon="🛡️",
    layout="wide",
)


@st.cache_resource(show_spinner="Loading CIRCL MISP Warninglists & LOLRMM catalog...")
def _load_filter() -> BenignIoCFilter:
    return BenignIoCFilter()


@st.cache_resource(show_spinner="Loading MITRE ATT&CK Enterprise KB & verifier...")
def _load_mapper(verifier: str) -> AttackMapper:
    return AttackMapper(verifier=verifier)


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
        max-height: 440px;
        overflow-y: auto;
        color: #0f172a;
      }
      mark.hl-ioc { background: #dbeafe; color: #1e40af; padding: 1px 4px; border-radius: 4px; font-weight: 600; }
      mark.hl-ttp { background: #ccfbf1; color: #115e59; padding: 1px 4px; border-radius: 4px; }
      mark.hl-benign { background: #fef3c7; color: #92400e; padding: 1px 4px; border-radius: 4px; text-decoration: line-through; }
    </style>
    """


def main() -> None:
    st.title("CTI-Verify v3.0 — Explainable Hybrid CTI Analyst Workbench")
    st.caption(
        "Mode C (Offline CPU Default) | OASIS STIX 2.1 + MITRE ATT&CK Enterprise + "
        "CIRCL MISP Warninglists + LOLRMM | IDB30102 Group O"
    )

    benign_filter = _load_filter()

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
                selected_file = st.selectbox("Select Advisory", options=advs, format_func=lambda p: p.stem)
            else:
                st.warning("No preloaded advisories found. Run `cti-verify fetch`.")
        elif input_mode == "Upload PDF or TXT":
            uploaded_file = st.file_uploader("Upload report (.pdf, .txt, .md, .html)", type=["pdf", "txt", "md", "html"])
        elif input_mode == "Paste Raw Text":
            pasted_text = st.text_area("Paste CTI report text", height=160, placeholder="Threat actors deployed ransomware...")
        else:
            live_url = st.text_input("Advisory URL", placeholder="https://www.cisa.gov/news-events/cybersecurity-advisories/aa26-293a")

        st.divider()
        st.header("Verification Controls")
        verifier_choice = st.selectbox("Stage 2B Verifier", ["tfidf", "minilm"], format_func=lambda v: "Mode C-Fast (BM25 + TF-IDF)" if v == "tfidf" else "Mode C-Semantic (BM25 + MiniLM)")
        ttp_threshold = st.slider("TTP Confidence Threshold", min_value=0.15, max_value=0.80, value=0.35, step=0.05)
        default_cos = 0.65 if verifier_choice == "minilm" else 0.25
        min_cosine = st.slider("Cosine Floor (Implicit TTPs)", min_value=0.05, max_value=0.80, value=default_cos, step=0.05)
        soft_flag = st.toggle("Soft-Flag Shared VPN/Cloud IPs", value=True)
        enable_lolrmm = st.toggle("LOLRMM Dual-Use Recovery", value=True)
        run_btn = st.button("Run Analysis", type="primary", use_container_width=True)

    mapper = _load_mapper(verifier_choice)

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
            with st.spinner(f"Analyzing {doc.doc_id} ({mapper.verifier})..."):
                st.session_state["cti_result"] = run_pipeline_on_doc(
                    doc=doc,
                    output_dir=None,
                    benign_filter=benign_filter,
                    mapper=mapper,
                    ttp_threshold=ttp_threshold,
                    min_cosine=min_cosine,
                    soft_flag_shared_infra=soft_flag,
                    enable_lolrmm_recovery=enable_lolrmm,
                )

    result: Dict[str, Any] | None = st.session_state.get("cti_result")
    if result is None:
        st.info("Select an advisory source in the sidebar and click **Run Analysis**.")
        return

    audit = result["audit"]
    counts = audit["counts"]
    verified_iocs = result["verified_iocs"]
    excluded_iocs = result["excluded_iocs"]
    verified_ttps = result["verified_ttps"]
    flagged_ttps = result["flagged_ttps"]

    # --- Top KPI Row ---
    k1, k2, k3, k4, k5, k6 = st.columns(6)
    k1.metric("Verified IoCs", counts["verified_iocs"], f"{counts.get('lolrmm_recovered_iocs', 0)} LOLRMM")
    k2.metric("Benign Filtered", counts["excluded_benign_iocs"])
    k3.metric("Verified TTPs", counts["verified_ttps"], f"{counts['flagged_ttps']} review", delta_color="off")
    k4.metric("STIX 2.1 Validation", f"{counts['stix_schema_errors']} errors")
    k5.metric("Evidence Grounding", f"{audit['evidence_grounding_rate_pct']:.1f}%")
    k6.metric("Runtime", f"{audit['runtime_seconds']:.2f}s", audit["verifier"])

    tab1, tab2, tab3, tab4, tab5, tab6 = st.tabs(
        [
            "1. Evidence & Audit",
            "2. STIX Threat Graph",
            "3. ATT&CK & Exports",
            "4. 3-Way Ablation (RO3)",
            "5. Campaign Correlation",
            "6. Noise Stress Test",
        ]
    )

    # --- Tab 1: Highlighted Evidence & Audit ---
    with tab1:
        st.subheader(f"Source Advisory: {audit['doc_id']} (Verifier: {audit['verifier']})")
        col_a, col_b, col_c = st.columns(3)
        show_ioc = col_a.checkbox("Verified IoCs (blue)", value=True)
        show_ttp = col_b.checkbox("Verified TTPs (teal)", value=True)
        show_benign = col_c.checkbox("Benign Filtered (amber)", value=True)

        hl_html = build_highlighted_html(
            result["doc"].raw_text,
            verified_iocs=verified_iocs if show_ioc else [],
            excluded_iocs=excluded_iocs if show_benign else [],
            verified_ttps=verified_ttps if show_ttp else [],
        )
        st.markdown(_render_evidence_css() + f'<div class="cti-src-box">{hl_html}</div>', unsafe_allow_html=True)

        st.markdown("#### Verified IoCs (includes LOLRMM Dual-Use Recovery Badges)")
        q_ioc = st.text_input("Search Verified IoCs", key="q_ioc", placeholder="Filter by IP, domain, hash, LOLRMM...")
        if verified_iocs:
            df_ioc = pd.DataFrame(
                [
                    {
                        "Type": i["ioc_type"].upper(),
                        "Value": i["value"],
                        "Badge / Verdict": (
                            "LOLRMM DUAL-USE" if i.get("verdict") == "retained_flagged_dual_use_rmm"
                            else ("SHARED INFRA" if i.get("verdict") == "retained_flagged_shared_infra" else "VERIFIED")
                        ),
                        "Confidence": i.get("confidence", 1.0),
                        "Span": f"[{i['start_char']}, {i['end_char']}]",
                        "Audit Note": i.get("warninglist_name") or "—",
                    }
                    for i in verified_iocs
                ]
            )
            if q_ioc:
                df_ioc = df_ioc[df_ioc.astype(str).apply(lambda c: c.str.contains(q_ioc, case=False, na=False)).any(axis=1)]
            st.dataframe(df_ioc, use_container_width=True, hide_index=True)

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
                        "Justification": t.justification,
                    }
                    for t in verified_ttps
                ]
            )
            if q_ttp:
                df_ttp = df_ttp[df_ttp.astype(str).apply(lambda c: c.str.contains(q_ttp, case=False, na=False)).any(axis=1)]
            st.dataframe(df_ttp, use_container_width=True, hide_index=True)

        with st.expander(f"Quarantined Benign IoCs ({len(excluded_iocs)})", expanded=False):
            if excluded_iocs:
                st.dataframe(
                    pd.DataFrame(
                        [
                            {
                                "Type": i["ioc_type"].upper(),
                                "Value": i["value"],
                                "Warninglist": i.get("warninglist_name", ""),
                                "Reason": i.get("reason", ""),
                            }
                            for i in excluded_iocs
                        ]
                    ),
                    use_container_width=True,
                    hide_index=True,
                )

    # --- Tab 2: Single-Advisory STIX Threat Graph ---
    with tab2:
        st.subheader("Interactive STIX 2.1 Relationship Graph (Offline PyVis)")
        st.caption(
            "Navy: Report | Blue: Verified IoC | Indigo: Shared VPN/Cloud IP | Amber: LOLRMM Dual-Use RMM | "
            "Teal Diamond: ATT&CK TTP | Purple Hexagon: Tactic"
        )
        components.html(result["graph_html"], height=600, scrolling=True)

    # --- Tab 3: ATT&CK Coverage & All 7 1-Click Exports ---
    with tab3:
        st.subheader("ATT&CK Tactic Coverage & 1-Click SOC Exports")
        tactic_counts: Counter[str] = Counter()
        for t in verified_ttps:
            for tac in [x.strip() for x in t.tactic.split(",") if x.strip()]:
                tactic_counts[tac] += 1
        if tactic_counts:
            df_tac = pd.DataFrame([{"Tactic": k, "Techniques": v} for k, v in tactic_counts.most_common()])
            fig_tac = px.bar(
                df_tac, x="Techniques", y="Tactic", orientation="h",
                color="Techniques", color_continuous_scale="Teal",
                title=f"ATT&CK Tactic Coverage — {audit['doc_id']}",
            )
            fig_tac.update_layout(yaxis={"categoryorder": "total ascending"}, height=380)
            st.plotly_chart(fig_tac, use_container_width=True)

        st.markdown("#### 1-Click Actionable Exports")
        r1 = st.columns(4)
        r1[0].download_button("STIX 2.1 Bundle (JSON)", json.dumps(result["stix_result"].bundle_dict, indent=2), f"{audit['doc_id']}_stix21.json", "application/json", use_container_width=True)
        r1[1].download_button("ATT&CK Navigator v4.5", json.dumps(result["navigator_layer"], indent=2), f"{audit['doc_id']}_navigator.json", "application/json", use_container_width=True)
        r1[2].download_button("Sigma Rule (YAML)", result["sigma_yaml"], f"{audit['doc_id']}_sigma.yml", "text/yaml", use_container_width=True)
        r1[3].download_button("YARA Rule (.yar)", result["yara_text"], f"{audit['doc_id']}.yar", "text/plain", use_container_width=True)

        r2 = st.columns(3)
        r2[0].download_button("MISP Event (JSON)", json.dumps(result["misp_event"], indent=2), f"{audit['doc_id']}_misp.json", "application/json", use_container_width=True)
        r2[1].download_button("Explainable HTML Report", result["html_report"], f"{audit['doc_id']}_report.html", "text/html", use_container_width=True)
        r2[2].download_button("Audit Log (CSV)", result["audit_csv_text"], f"{audit['doc_id']}_audit.csv", "text/csv", use_container_width=True)

    # --- Tab 4: 3-Way Ablation & Statistical Benchmark ---
    with tab4:
        st.subheader("3-Way Semantic Ablation & Statistical Significance (RO3)")
        eval_file = RESULTS_DIR / "evaluation_summary.json"
        if not eval_file.exists():
            st.warning("Run `cti-verify eval --ablation` to populate benchmark results.")
        else:
            ev = json.loads(eval_file.read_text(encoding="utf-8"))
            agg = ev["aggregate"]
            metrics = ["IoC Precision", "IoC Recall", "IoC F1", "TTP Precision", "TTP Macro-F1"]
            fig = go.Figure()
            for key, label, color in [
                ("B1_Regex_Only", "B1: Regex-Only", "#94a3b8"),
                ("Mode_C_Fast_TFIDF", "Mode C-Fast (TF-IDF)", "#0d9488"),
                ("Mode_C_Semantic_MiniLM", "Mode C-Semantic (MiniLM)", "#4f46e5"),
            ]:
                if key not in agg:
                    continue
                s = agg[key]
                fig.add_trace(
                    go.Bar(
                        name=label,
                        x=metrics,
                        y=[s["ioc_precision"] * 100, s["ioc_recall"] * 100, s["ioc_f1"] * 100, s["ttp_precision"] * 100, s["ttp_macro_f1"] * 100],
                        marker_color=color,
                    )
                )
            fig.update_layout(barmode="group", yaxis_range=[0, 110], yaxis_title="Score (%)", height=410)
            st.plotly_chart(fig, use_container_width=True)

            st_tests = ev.get("statistical_tests", {})
            if st_tests:
                st.markdown("#### Paired Wilcoxon Signed-Rank & Bootstrap 95% CI")
                st.dataframe(
                    pd.DataFrame([{"Comparison": k, **v} for k, v in st_tests.items()]),
                    use_container_width=True,
                    hide_index=True,
                )

    # --- Tab 5: Cross-Campaign Correlation ---
    with tab5:
        st.subheader("Cross-Advisory Campaign Correlation")
        corr_dir = RESULTS_DIR / "campaign_correlation"
        corr_json = corr_dir / "correlation_summary.json"
        corr_html = corr_dir / "campaign_correlation_graph.html"
        if not corr_json.exists():
            st.warning("Run `cti-verify correlate` to generate campaign correlation artifacts.")
        else:
            cdata = json.loads(corr_json.read_text(encoding="utf-8"))
            mc1, mc2, mc3, mc4 = st.columns(4)
            mc1.metric("Advisories Linked", cdata["advisory_count"])
            mc2.metric("Shared CVEs", cdata["shared_cve_count"])
            mc3.metric("Shared ATT&CK TTPs", cdata["shared_ttp_count"])
            mc4.metric("Shared IoCs", cdata["shared_ioc_count"])
            if corr_html.exists():
                components.html(corr_html.read_text(encoding="utf-8"), height=620, scrolling=True)
            if cdata.get("shared_cves"):
                st.markdown("#### Shared CVEs Across Advisories")
                st.dataframe(pd.DataFrame(cdata["shared_cves"]), use_container_width=True, hide_index=True)
            if cdata.get("top_shared_ttps"):
                st.markdown("#### Most Frequent ATT&CK Techniques")
                st.dataframe(pd.DataFrame(cdata["top_shared_ttps"][:20]), use_container_width=True, hide_index=True)

    # --- Tab 6: Adversarial Noise Stress Test ---
    with tab6:
        st.subheader("Adversarial Noise & Malformed-STIX Robustness Stress Test")
        noise_slider = st.slider("Decoys to inject per advisory", min_value=4, max_value=14, value=12, step=2)
        run_stress = st.button("Run Live Stress Test (3 sample advisories)")
        stress_data = None
        if run_stress:
            with st.spinner("Injecting benign decoys & malformed STIX objects..."):
                stress_data = run_stress_test(
                    input_dir=ADVISORIES_DIR,
                    output_dir=RESULTS_DIR,
                    sample_count=3,
                    noise_per_advisory=noise_slider,
                )
        elif (RESULTS_DIR / "stress_test_summary.json").exists():
            stress_data = json.loads((RESULTS_DIR / "stress_test_summary.json").read_text(encoding="utf-8"))

        if stress_data:
            b1 = stress_data["aggregate"]["B1_Regex_Only"]
            hyb = stress_data["aggregate"]["CTI_Verify"]
            fig_s = go.Figure(
                data=[
                    go.Bar(
                        name="B1: Regex-Only",
                        x=["FP Injection % (↓)", "Final STIX Err % (↓)", "STIX Rejection % (↑)", "TP Preservation % (↑)"],
                        y=[b1["avg_fp_injection_rate_pct"], b1["avg_final_stix_error_rate_pct"], b1["avg_schema_rejection_rate_pct"], b1["avg_tp_preservation_pct"]],
                        marker_color="#f59e0b",
                    ),
                    go.Bar(
                        name="CTI-Verify v3.0",
                        x=["FP Injection % (↓)", "Final STIX Err % (↓)", "STIX Rejection % (↑)", "TP Preservation % (↑)"],
                        y=[hyb["avg_fp_injection_rate_pct"], hyb["avg_final_stix_error_rate_pct"], hyb["avg_schema_rejection_rate_pct"], hyb["avg_tp_preservation_pct"]],
                        marker_color="#0d9488",
                    ),
                ]
            )
            fig_s.update_layout(barmode="group", yaxis_range=[0, 115], height=400)
            st.plotly_chart(fig_s, use_container_width=True)
        else:
            st.info("Run `cti-verify stress-test` or click the button above.")


if __name__ == "__main__":
    main()
