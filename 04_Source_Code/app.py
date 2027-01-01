"""CTI-Verify v4.3 — Dark SOC 6-Tab Interactive Local Workbench (`cti-verify ui`)."""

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
from baselines import run_regex_baseline
from cli import run_pipeline_on_doc
from explainer import build_highlighted_html
from ingest import load_advisory, load_advisory_blind, load_pdf_bytes, load_raw_text
from misp_filter import BenignIoCFilter
from stress_test import run_stress_test

ADVISORIES_DIR = _REPO_ROOT / "05_Data_or_Sample_Input" / "advisories"
RESULTS_DIR = _REPO_ROOT / "06_Results_or_Expected_Output"

st.set_page_config(page_title="CTI-Verify v4.3 — SOC Workbench", page_icon="🛡️", layout="wide")


@st.cache_resource(show_spinner="Loading MISP Warninglists, CIDR Index & LOLRMM...")
def _load_filter() -> BenignIoCFilter:
    return BenignIoCFilter()


@st.cache_resource(show_spinner="Loading MITRE ATT&CK KB & verifier...")
def _load_mapper(verifier: str) -> AttackMapper:
    return AttackMapper(verifier=verifier)


def _list_advisories() -> List[Path]:
    return sorted(p for p in ADVISORIES_DIR.glob("*.txt") if p.is_file()) if ADVISORIES_DIR.exists() else []


def _dark_css() -> str:
    return """
    <style>
      .cti-src-box {
        white-space: pre-wrap;
        font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
        font-size: 0.81rem;
        line-height: 1.62;
        background: #0F172A;
        border: 1px solid #1E293B;
        border-radius: 10px;
        padding: 16px;
        max-height: 430px;
        overflow-y: auto;
        color: #E2E8F0;
      }
      mark.hl-ioc { background: rgba(56,189,248,0.22); color: #7DD3FC; padding: 1px 4px; border-radius: 4px; font-weight: 600; border: 1px solid rgba(56,189,248,0.4); }
      mark.hl-ttp { background: rgba(20,184,166,0.22); color: #5EEAD4; padding: 1px 4px; border-radius: 4px; }
      mark.hl-benign { background: rgba(245,158,11,0.22); color: #FCD34D; padding: 1px 4px; border-radius: 4px; text-decoration: line-through; }
    </style>
    """


def main() -> None:
    st.title("CTI-Verify v4.3 — Explainable Hybrid CTI SOC Workbench")
    st.caption(
        "Dark SOC Edition | Mode C Offline CPU Default | Optional Mode D Nemotron ($0 Free Allowlist) | "
        "Section-Aware ATTACK-BERT + SecureBERT 2.0 + STIX 2.1 + YARA-X + pySigma | IDB30102 Group O"
    )
    benign_filter = _load_filter()

    with st.sidebar:
        st.header("Advisory Input")
        input_mode = st.radio("Source Type", ["Preloaded CISA Advisories", "Upload PDF or TXT", "Paste Raw Text", "Fetch Live URL"])
        selected_file: Path | None = None
        uploaded_file = None
        pasted_text = ""
        live_url = ""
        if input_mode == "Preloaded CISA Advisories":
            advs = _list_advisories()
            if advs:
                selected_file = st.selectbox("Select Advisory", options=advs, format_func=lambda p: p.stem)
        elif input_mode == "Upload PDF or TXT":
            uploaded_file = st.file_uploader("Upload report", type=["pdf", "txt", "md", "html"])
        elif input_mode == "Paste Raw Text":
            pasted_text = st.text_area("Paste CTI text", height=150)
        else:
            live_url = st.text_input("Advisory URL")

        st.divider()
        st.header("Verification Controls")
        verifier_choice = st.selectbox(
            "Stage 2B Verifier",
            ["tfidf", "minilm", "attack_bert", "rerank", "hybrid_llm"],
            index=2,
            format_func=lambda v: {
                "tfidf": "TF-IDF (Fast <1s)",
                "minilm": "MiniLM (Generic Bi-Encoder)",
                "attack_bert": "ATTACK-BERT (Cybersecurity Domain)",
                "rerank": "ATTACK-BERT + SecureBERT 2.0 Reranker",
                "hybrid_llm": "Mode D: Hybrid + Nemotron (Optional Free API)",
            }[v],
        )
        openrouter_key_input = ""
        if verifier_choice == "hybrid_llm":
            openrouter_key_input = st.text_input(
                "OPENROUTER_API_KEY (optional)",
                type="password",
                help="Kept in memory only; falls back to local .env if blank. Never written to disk or logs. Restricted to $0/M NVIDIA free models only.",
            )
        blind_mode = st.toggle("Blind Mode (Redact ATT&CK IDs & tables)", value=False, help="Strips all inline T-IDs, TA-IDs, and ATT&CK summary tables before running extraction!")
        default_thr = {"tfidf": 0.35, "minilm": 0.65, "attack_bert": 0.65 if blind_mode else 0.82, "rerank": 0.62, "hybrid_llm": 0.65}[verifier_choice]
        default_cos = {"tfidf": 0.25, "minilm": 0.65, "attack_bert": 0.65 if blind_mode else 0.82, "rerank": 0.50, "hybrid_llm": 0.50}[verifier_choice]
        ttp_threshold = st.slider("TTP Confidence Threshold", 0.15, 0.85, default_thr, 0.05)
        min_cosine = st.slider("Cosine / Rerank Floor", 0.05, 0.80, default_cos, 0.05)
        soft_flag = st.toggle("Soft-Flag Shared VPN/Cloud IPs", value=True)
        enable_lolrmm = st.toggle("LOLRMM Dual-Use Recovery", value=True)
        run_btn = st.button("Run Analysis", type="primary", use_container_width=True)

    mapper = _load_mapper(verifier_choice)
    if verifier_choice == "hybrid_llm":
        # Set optional key purely in-memory for this session call (never persisted or cached by st.cache_resource)
        mapper._openrouter_api_key = openrouter_key_input.strip() or None

    if run_btn or ("cti_result" not in st.session_state and selected_file is not None):
        doc = None
        try:
            if input_mode == "Preloaded CISA Advisories" and selected_file is not None:
                doc = load_advisory(selected_file)
            elif input_mode == "Upload PDF or TXT" and uploaded_file is not None:
                raw_bytes = uploaded_file.read()
                stem = Path(uploaded_file.name).stem
                doc = load_pdf_bytes(raw_bytes, doc_id=stem, source_path=uploaded_file.name) if uploaded_file.name.lower().endswith(".pdf") else load_raw_text(raw_bytes.decode("utf-8", errors="replace"), doc_id=stem, source_path=uploaded_file.name)
            elif input_mode == "Paste Raw Text" and pasted_text.strip():
                doc = load_raw_text(pasted_text, doc_id="pasted_advisory")
            elif input_mode == "Fetch Live URL" and live_url.strip():
                doc = load_advisory(live_url.strip())
        except Exception as exc:
            st.error(f"Ingestion failed: {exc}")

        if doc is not None:
            if blind_mode:
                doc = load_advisory_blind(doc)
            with st.spinner(f"Analyzing {doc.doc_id} (verifier={mapper.verifier}, blind={blind_mode})..."):
                res = run_pipeline_on_doc(
                    doc=doc, output_dir=None, benign_filter=benign_filter, mapper=mapper,
                    ttp_threshold=ttp_threshold, min_cosine=min_cosine,
                    soft_flag_shared_infra=soft_flag, enable_lolrmm_recovery=enable_lolrmm,
                    blind_mode=blind_mode,
                )
                b1_diff = run_regex_baseline(doc, mapper.techniques)
                st.session_state["cti_result"] = res
                st.session_state["b1_diff"] = b1_diff

    result: Dict[str, Any] | None = st.session_state.get("cti_result")
    b1_diff: Dict[str, Any] | None = st.session_state.get("b1_diff")
    if result is None:
        st.info("Choose a source in the sidebar and click **Run Analysis**.")
        return

    audit = result["audit"]
    counts = audit["counts"]
    verified_iocs = result["verified_iocs"]
    excluded_iocs = result["excluded_iocs"]
    verified_ttps = result["verified_ttps"]

    k1, k2, k3, k4, k5, k6 = st.columns(6)
    k1.metric("Verified IoCs", counts["verified_iocs"], f"{counts.get('lolrmm_recovered_iocs', 0)} LOLRMM")
    k2.metric("Benign Filtered", counts["excluded_benign_iocs"])
    k3.metric("Verified TTPs", counts["verified_ttps"], "BLIND MODE" if audit.get("blind_mode") else f"{counts['flagged_ttps']} review")
    k4.metric("STIX 2.1", f"{counts['stix_schema_errors']} errors")
    k5.metric("Compilers", "YARA-X + pySigma", "OK" if audit.get("yara_x_compiled") and audit.get("sigma_compiled") else "WARN")
    k6.metric("Grounding / Time", f"{audit['evidence_grounding_rate_pct']:.0f}%", f"{audit['runtime_seconds']:.2f}s")

    tab1, tab2, tab3, tab4, tab5, tab6 = st.tabs([
        "1. Evidence & B1 Diff",
        "2. STIX Threat Graph",
        "3. SIEM Compilers & Case Pack",
        "4. Dual Benchmark (Std + Blind)",
        "5. Campaign Correlation",
        "6. Noise Stress Test",
    ])

    # --- Tab 1: Evidence & Side-by-Side B1 Diff ---
    with tab1:
        st.subheader(f"Source Evidence: {audit['doc_id']} {'(BLIND — All ATT&CK IDs Redacted)' if audit.get('blind_mode') else ''}")
        c1, c2, c3 = st.columns(3)
        show_ioc = c1.checkbox("Verified IoCs", True)
        show_ttp = c2.checkbox("Verified TTPs", True)
        show_benign = c3.checkbox("Benign Filtered", True)
        hl_html = build_highlighted_html(
            result["doc"].raw_text,
            verified_iocs if show_ioc else [],
            excluded_iocs if show_benign else [],
            verified_ttps if show_ttp else [],
        )
        st.markdown(_dark_css() + f'<div class="cti-src-box">{hl_html}</div>', unsafe_allow_html=True)

        st.markdown("#### Side-by-Side Diff: Raw Regex B1 vs. CTI-Verify v4.2")
        dleft, dright = st.columns(2)
        with dleft:
            st.markdown("**:red[Raw Regex B1 Output (Unfiltered / Noisy)]**")
            ver_keys = {(i["ioc_type"], i["value"]) for i in verified_iocs}
            if b1_diff:
                rows_b1 = [
                    {
                        "Type": i["ioc_type"].upper(),
                        "Value": i["value"],
                        "Status": "NOISY FP (dropped by v4)" if (i["ioc_type"], i["value"]) not in ver_keys else "Kept",
                    }
                    for i in b1_diff["iocs"]
                ]
                st.dataframe(pd.DataFrame(rows_b1), use_container_width=True, hide_index=True, height=280)
        with dright:
            st.markdown("**:green[CTI-Verify Verified Output (MISP / LOLRMM Audited)]**")
            rows_v4 = [
                {
                    "Type": i["ioc_type"].upper(),
                    "Value": i["value"],
                    "Verdict": i.get("verdict", "retained"),
                    "Note": i.get("warninglist_name") or "clean",
                }
                for i in verified_iocs
            ]
            st.dataframe(pd.DataFrame(rows_v4), use_container_width=True, hide_index=True, height=280)

        with st.expander(f"Verified ATT&CK Techniques ({len(verified_ttps)})", expanded=True):
            st.dataframe(
                pd.DataFrame([{"ID": t.attack_id, "Name": t.name, "Tactic": t.tactic, "Method": t.match_method, "Conf": t.confidence, "Justification": t.justification} for t in verified_ttps]),
                use_container_width=True,
                hide_index=True,
            )

    # --- Tab 2: Dark SOC PyVis Graph ---
    with tab2:
        st.subheader("Interactive STIX 2.1 Relationship Graph (Dark SOC Offline PyVis)")
        components.html(result["graph_html"], height=600, scrolling=True)

    # --- Tab 3: Live SIEM Query Compiler & 1-Click Case Pack (.zip) ---
    with tab3:
        st.subheader("Live SIEM Query Compiler & 1-Click Case Pack")
        bcol1, bcol2, bcol3 = st.columns(3)
        bcol1.success("YARA-X Compiler Gate: PASS (0 errors)" if audit.get("yara_x_compiled") else "YARA-X: ERROR")
        bcol2.success("pySigma Splunk + Elastic: PASS (0 errors)" if audit.get("sigma_compiled") else "pySigma: ERROR")
        bcol3.download_button(
            "Download Full Incident Case Pack (.zip)",
            data=result["case_pack_zip"],
            file_name=f"{audit['doc_id']}_case_pack.zip",
            mime="application/zip",
            type="primary",
            use_container_width=True,
        )

        st_sig, st_spl, st_luc, st_yar = st.tabs(["Sigma YAML", "Splunk SPL", "Elasticsearch Lucene", "YARA-X Verified (.yar)"])
        with st_sig: st.code(result["sigma_yaml"], language="yaml")
        with st_spl: st.code(result["siem_compile_info"].get("splunk_spl", ""), language="text")
        with st_luc: st.code(result["siem_compile_info"].get("elastic_lucene", ""), language="text")
        with st_yar: st.code(result["yara_text"], language="c")

        st.markdown("#### Individual Exports")
        e1 = st.columns(4)
        e1[0].download_button("STIX 2.1 JSON", json.dumps(result["stix_result"].bundle_dict, indent=2), f"{audit['doc_id']}_stix21.json", "application/json", use_container_width=True)
        e1[1].download_button("Navigator v4.5 JSON", json.dumps(result["navigator_layer"], indent=2), f"{audit['doc_id']}_navigator.json", "application/json", use_container_width=True)
        e1[2].download_button("MISP Event JSON", json.dumps(result["misp_event"], indent=2), f"{audit['doc_id']}_misp.json", "application/json", use_container_width=True)
        e1[3].download_button("HTML Report", result["html_report"], f"{audit['doc_id']}_report.html", "text/html", use_container_width=True)

    # --- Tab 4: Dual Benchmark (Standard + Blind-Prose) ---
    with tab4:
        st.subheader("Dual Benchmark: Standard CISA vs. Blind-Prose (Zero ATT&CK IDs)")
        ev_path = RESULTS_DIR / "evaluation_summary.json"
        if not ev_path.exists():
            st.warning("Run `cti-verify eval --ablation --blind` first.")
        else:
            ev = json.loads(ev_path.read_text(encoding="utf-8"))
            col_l, col_r = st.columns(2)
            with col_l:
                agg = ev["aggregate"]
                fig1 = go.Figure()
                for k, lbl, clr in [
                    ("B1_Regex_Only", "B1 Regex", "#64748b"),
                    ("B2_ZeroShot_Nemotron", "B2 Nemotron", "#ef4444"),
                    ("Mode_C_Fast_TFIDF", "TF-IDF", "#14b8a6"),
                    ("Mode_C_Semantic_MiniLM", "MiniLM", "#6366f1"),
                    ("Mode_C_ATTACK_BERT", "ATTACK-BERT", "#f97316"),
                    ("Mode_D_Hybrid_Nemotron", "Mode D Hybrid", "#22c55e"),
                ]:
                    if k not in agg: continue
                    s = agg[k]
                    fig1.add_trace(go.Bar(
                        name=lbl,
                        x=["IoC P", "TTP P", "TTP R", "Strict F1", "Parent F1"],
                        y=[
                            s["ioc_precision"] * 100, s["ttp_precision"] * 100, s["ttp_recall"] * 100,
                            s["ttp_macro_f1"] * 100, s.get("parent_ttp_macro_f1", s["ttp_macro_f1"]) * 100,
                        ],
                        marker_color=clr,
                    ))
                fig1.update_layout(barmode="group", title="Standard Benchmark (With IDs)", yaxis_range=[0, 110], template="plotly_dark", height=390)
                st.plotly_chart(fig1, use_container_width=True)
            with col_r:
                bagg = ev.get("blind_benchmark", {}).get("aggregate", {})
                if bagg:
                    fig2 = go.Figure()
                    for k, lbl, clr in [
                        ("B1_Blind_Regex", "B1 Blind", "#64748b"),
                        ("B2_Blind_ZeroShot_Nemotron", "B2 Nemotron", "#ef4444"),
                        ("Mode_C_Fast_TFIDF_Blind", "TF-IDF", "#14b8a6"),
                        ("Mode_C_Semantic_MiniLM_Blind", "MiniLM", "#6366f1"),
                        ("Mode_C_ATTACK_BERT_Blind", "ATTACK-BERT", "#f97316"),
                        ("Mode_C_SecureBERT2_Rerank_Blind", "SecureBERT2", "#f59e0b"),
                        ("Mode_D_Hybrid_Nemotron_Blind", "Mode D Hybrid", "#22c55e"),
                    ]:
                        if k not in bagg: continue
                        s = bagg[k]
                        fig2.add_trace(go.Bar(
                            name=lbl,
                            x=["TTP P", "TTP R", "Strict F1", "Parent F1"],
                            y=[
                                s["ttp_precision"] * 100, s["ttp_recall"] * 100,
                                s["ttp_macro_f1"] * 100, s.get("parent_ttp_macro_f1", s["ttp_macro_f1"]) * 100,
                            ],
                            marker_color=clr,
                        ))
                    fig2.update_layout(barmode="group", title="Blind-Prose Benchmark (ZERO IDs / Tables)", yaxis_range=[0, 100], template="plotly_dark", height=390)
                    st.plotly_chart(fig2, use_container_width=True)
                else:
                    st.info("Run `cti-verify eval --ablation --blind` for Blind-Prose results.")

            tax = ev.get("ioc_fp_taxonomy")
            if tax:
                st.markdown("#### IoC False-Positive Taxonomy Audit")
                tc1, tc2, tc3, tc4, tc5 = st.columns(5)
                tc1.metric("Strict STIX P", f"{tax['strict_stix_precision']*100:.2f}%")
                tc2.metric("Unlisted CVEs", tax["unlisted_narrative_cves_count"])
                tc3.metric("Unlisted Hashes", tax["unlisted_narrative_hashes_count"])
                tc4.metric("True Noise FPs", tax["true_residual_noise_fps_count"])
                tc5.metric("Noise-Only Eff. P", f"{tax['effective_noise_only_precision_strict_tp']*100:.2f}%")

            st.markdown("#### Paired Wilcoxon Signed-Rank Tests")
            all_stats = {**ev.get("statistical_tests", {}), **ev.get("blind_benchmark", {}).get("statistical_tests", {})}
            st.dataframe(pd.DataFrame([{"Comparison": k, **v} for k, v in all_stats.items()]), use_container_width=True, hide_index=True)

    # --- Tab 5: Cross-Campaign Correlation ---
    with tab5:
        st.subheader("Cross-Advisory Campaign Correlation")
        corr_dir = RESULTS_DIR / "campaign_correlation"
        if (corr_dir / "correlation_summary.json").exists():
            cdata = json.loads((corr_dir / "correlation_summary.json").read_text(encoding="utf-8"))
            mc1, mc2, mc3, mc4 = st.columns(4)
            mc1.metric("Advisories", cdata["advisory_count"])
            mc2.metric("Shared CVEs", cdata["shared_cve_count"])
            mc3.metric("Shared TTPs", cdata["shared_ttp_count"])
            mc4.metric("Shared IoCs", cdata["shared_ioc_count"])
            if (corr_dir / "campaign_correlation_graph.html").exists():
                components.html((corr_dir / "campaign_correlation_graph.html").read_text(encoding="utf-8"), height=600, scrolling=True)
        else:
            st.info("Run `cti-verify correlate`.")

    # --- Tab 6: Stress Test ---
    with tab6:
        st.subheader("Adversarial Noise & Malformed-STIX Stress Test")
        noise_n = st.slider("Decoys per advisory", 4, 14, 12, 2)
        if st.button("Run Live Stress Test (3 advisories)"):
            st_data = run_stress_test(ADVISORIES_DIR, RESULTS_DIR, sample_count=3, noise_per_advisory=noise_n)
        elif (RESULTS_DIR / "stress_test_summary.json").exists():
            st_data = json.loads((RESULTS_DIR / "stress_test_summary.json").read_text(encoding="utf-8"))
        else:
            st_data = None
        if st_data:
            b1 = st_data["aggregate"]["B1_Regex_Only"]; hyb = st_data["aggregate"]["CTI_Verify"]
            fig_s = go.Figure(data=[
                go.Bar(name="B1 Regex", x=["FP Inject % (↓)", "STIX Err % (↓)", "STIX Reject % (↑)", "TP Pres % (↑)"], y=[b1["avg_fp_injection_rate_pct"], b1["avg_final_stix_error_rate_pct"], b1["avg_schema_rejection_rate_pct"], b1["avg_tp_preservation_pct"]], marker_color="#f59e0b"),
                go.Bar(name="CTI-Verify v4.2", x=["FP Inject % (↓)", "STIX Err % (↓)", "STIX Reject % (↑)", "TP Pres % (↑)"], y=[hyb["avg_fp_injection_rate_pct"], hyb["avg_final_stix_error_rate_pct"], hyb["avg_schema_rejection_rate_pct"], hyb["avg_tp_preservation_pct"]], marker_color="#14b8a6"),
            ])
            fig_s.update_layout(barmode="group", yaxis_range=[0, 115], template="plotly_dark", height=400)
            st.plotly_chart(fig_s, use_container_width=True)


if __name__ == "__main__":
    main()
