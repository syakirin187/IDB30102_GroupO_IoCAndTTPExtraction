"""Generate TECH_REALITY.md snapshot for CTI-Verify v4.2 (with secret-leak guard)."""

from __future__ import annotations

import json
import platform
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import List

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "04_Source_Code"
DATA_DIR = REPO_ROOT / "05_Data_or_Sample_Input"
RESULTS_DIR = REPO_ROOT / "06_Results_or_Expected_Output"


def build_tree(base: Path, max_depth: int = 2) -> List[str]:
    lines: List[str] = [f"{base.name}/"]

    def _walk(p: Path, prefix: str, depth: int) -> None:
        if depth > max_depth:
            return
        entries = sorted(
            [e for e in p.iterdir() if e.name != "__pycache__" and not e.name.startswith(".")],
            key=lambda x: (not x.is_dir(), x.name.lower()),
        )
        for i, entry in enumerate(entries):
            conn = "└── " if i == len(entries) - 1 else "├── "
            if entry.is_dir():
                sub_count = sum(1 for _ in entry.iterdir())
                lines.append(f"{prefix}{conn}{entry.name}/ ({sub_count} items)")
                if depth < max_depth:
                    ext = "    " if i == len(entries) - 1 else "│   "
                    _walk(entry, prefix + ext, depth + 1)
            else:
                lines.append(f"{prefix}{conn}{entry.name} ({entry.stat().st_size:,} bytes)")

    _walk(base, "", 1)
    return lines


def get_installed_versions() -> List[str]:
    req_lines = [
        line.strip().split("==")[0].split(">=")[0].split("<")[0].strip().lower()
        for line in (REPO_ROOT / "requirements.txt").read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    req_norm = {r.replace("-", "_") for r in req_lines} | {"torch", "transformers"}
    proc = subprocess.run([sys.executable, "-m", "pip", "freeze"], capture_output=True, text=True, check=False)
    matched: List[str] = []
    for line in proc.stdout.splitlines():
        if "==" not in line:
            continue
        pkg = line.split("==", 1)[0].strip().lower()
        if pkg in req_norm or pkg.replace("-", "_") in req_norm:
            matched.append(line.strip())
    return sorted(matched, key=str.lower)


def run_cmd(cmd: List[str]) -> str:
    proc = subprocess.run(cmd, cwd=str(REPO_ROOT), capture_output=True, text=True, check=False)
    out = (proc.stdout + "\n" + proc.stderr).strip()
    return f"$ {' '.join(cmd)}\n(exit={proc.returncode})\n{out}"


def main() -> int:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    cti_bin = str(Path(sys.executable).parent / "cti-verify.exe")
    if not Path(cti_bin).exists():
        cti_bin = shutil.which("cti-verify") or "cti-verify"

    doctor_out = run_cmd([cti_bin, "doctor"])
    pytest_out = run_cmd([sys.executable, "-m", "pytest", "-v", "04_Source_Code/tests/test_pipeline.py"])
    batch_out = run_cmd([cti_bin, "batch", "--verifier", "attack_bert"])
    corr_out = run_cmd([cti_bin, "correlate"])
    stress_out = run_cmd([cti_bin, "stress-test"])
    eval_out = run_cmd([cti_bin, "eval", "--ablation", "--blind", "--llm-baseline"])

    eval_data = json.loads((RESULTS_DIR / "evaluation_summary.json").read_text(encoding="utf-8")) if (RESULTS_DIR / "evaluation_summary.json").exists() else {}
    corr_data = json.loads((RESULTS_DIR / "campaign_correlation" / "correlation_summary.json").read_text(encoding="utf-8")) if (RESULTS_DIR / "campaign_correlation" / "correlation_summary.json").exists() else {}
    stress_data = json.loads((RESULTS_DIR / "stress_test_summary.json").read_text(encoding="utf-8")) if (RESULTS_DIR / "stress_test_summary.json").exists() else {}

    lines: List[str] = [
        "# TECH_REALITY.md — CTI-Verify v4.2 Executed Repository Snapshot",
        "",
        f"> **Generated:** {now}  ",
        "> **Project:** `IDB30102_GroupO_ExplainableHybridCTI` / `CTI-Verify v4.2` (Mode C Offline CPU Default + Optional Mode D `$0/M` NVIDIA Free Allowlist)  ",
        "> **Status Label:** Preliminary Proof-of-Concept / Expected Outputs",
        "",
        "## 1. Environment & Installed Package Versions",
        f"- **Python:** `{platform.python_version()}` (`{sys.executable}`)",
        f"- **CLI Entrypoint:** `{cti_bin}`",
        "- **OS:** " + platform.platform(),
        "",
        "```text",
        *get_installed_versions(),
        "```",
        "",
        "## 2. Repository Directory Tree Summary",
        "```text",
        *build_tree(SRC_DIR, max_depth=2),
        *build_tree(DATA_DIR, max_depth=1),
        *build_tree(RESULTS_DIR, max_depth=1),
        *build_tree(REPO_ROOT / "scripts", max_depth=1),
        "```",
        "",
        "## 3. Executed Verification Commands",
        "### 3.1 Environment Doctor (`cti-verify doctor`)",
        "```text", doctor_out, "```", "",
        "### 3.2 Offline Test Suite + Live HTTP/Streamlit Smoke Tests (`pytest`)",
        "```text", pytest_out, "```", "",
        "### 3.3 Batch Pipeline (`cti-verify batch --verifier attack_bert`)",
        "```text", batch_out, "```", "",
        "### 3.4 Cross-Campaign Correlation (`cti-verify correlate`)",
        "```text", corr_out, "```", "",
        "### 3.5 Adversarial Noise Stress Test (`cti-verify stress-test`)",
        "```text", stress_out, "```", "",
        "### 3.6 Full Head-to-Head Dual Benchmark (`cti-verify eval --ablation --blind --llm-baseline`)",
        "```text", eval_out, "```", "",
    ]

    if eval_data:
        agg = eval_data["aggregate"]
        lines.extend([
            "## 4. Standard & Blind-Prose Head-to-Head Results (`evaluation_summary.json`)",
            f"- **Paired CISA Advisories:** `{eval_data['advisory_count']}` | **ATT&CK Techniques:** `{eval_data['kb_technique_count']}` | **STIX Procedures:** `{eval_data.get('procedure_count', 0)}` | **Tool Priors:** `{eval_data.get('tool_prior_count', 0)}` | **LOLRMM Recovered:** `{eval_data.get('total_lolrmm_recovered', 0)}`",
            f"- **B2 Status:** `{eval_data.get('b2_llm_status')}` | **Mode D Status:** `{eval_data.get('mode_d_llm_status')}` | **B2 Hallucinated TTPs:** `{eval_data.get('b2_hallucinated_ttps_total', 0)}` | **Mode D Hallucinations Rejected:** `{eval_data.get('mode_d_hallucinations_rejected_total', 0)}`",
            "",
            "### 4.1 Standard CISA Benchmark (With Explicit IDs)",
            "| System | IoC TP | IoC FP | IoC Precision | IoC F1 | TTP P | TTP R | Strict Macro-F1 | Parent Macro-F1 | STIX Err % | Grounding % | Avg Time (s) |",
            "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
        ])
        for key in ("B1_Regex_Only", "B2_ZeroShot_Nemotron", "Mode_C_Fast_TFIDF", "Mode_C_Semantic_MiniLM", "Mode_C_ATTACK_BERT", "Mode_D_Hybrid_Nemotron"):
            if key not in agg:
                continue
            s = agg[key]
            lines.append(
                f"| **{key}** | {s['ioc_tp']} | {s['ioc_fp']} | {s['ioc_precision']:.4f} | {s['ioc_f1']:.4f} | "
                f"{s['ttp_precision']:.4f} | {s['ttp_recall']:.4f} | {s['ttp_macro_f1']:.4f} | "
                f"{s.get('parent_ttp_macro_f1', s['ttp_macro_f1']):.4f} | {s['avg_schema_error_rate_pct']:.2f}% | "
                f"{s['avg_evidence_grounding_rate_pct']:.2f}% | {s['avg_runtime_seconds']:.4f} |"
            )

        bagg = eval_data.get("blind_benchmark", {}).get("aggregate", {})
        if bagg:
            lines.extend([
                "",
                "### 4.2 Blind-Prose Benchmark (ZERO ATT&CK IDs / Summary Tables)",
                "| System | TTP P | TTP R | Strict Macro-F1 | Parent Macro-F1 | Grounding % | Avg Time (s) |",
                "| :--- | ---: | ---: | ---: | ---: | ---: | ---: |",
            ])
            for key in ("B1_Blind_Regex", "B2_Blind_ZeroShot_Nemotron", "Mode_C_Fast_TFIDF_Blind", "Mode_C_Semantic_MiniLM_Blind", "Mode_C_ATTACK_BERT_Blind", "Mode_C_SecureBERT2_Rerank_Blind", "Mode_D_Hybrid_Nemotron_Blind"):
                if key not in bagg:
                    continue
                s = bagg[key]
                lines.append(
                    f"| **{key}** | {s['ttp_precision']:.4f} | {s['ttp_recall']:.4f} | {s['ttp_macro_f1']:.4f} | "
                    f"{s.get('parent_ttp_macro_f1', s['ttp_macro_f1']):.4f} | {s['avg_evidence_grounding_rate_pct']:.2f}% | {s['avg_runtime_seconds']:.4f} |"
                )

        tax = eval_data.get("ioc_fp_taxonomy", {})
        if tax:
            lines.extend([
                "",
                "### 4.3 IoC False-Positive Taxonomy Audit",
                f"- **Strict STIX TP:** `{tax.get('ioc_tp')}` | **Total Strict FPs:** `{tax.get('total_strict_fps')}`",
                f"- **Unlisted Narrative CVEs:** `{tax.get('unlisted_narrative_cves_count')}` | **Unlisted Narrative Hashes:** `{tax.get('unlisted_narrative_hashes_count')}` | **True Residual Noise FPs:** `{tax.get('true_residual_noise_fps_count')}` (`{tax.get('true_residual_noise_by_type')}`)",
                f"- **Strict STIX Precision:** `{tax.get('strict_stix_precision'):.4f}` | **Effective Noise-Only Precision (strict TP):** `{tax.get('effective_noise_only_precision_strict_tp'):.4f}` | **Effective Noise-Only Precision (incl. narrative CVEs/hashes):** `{tax.get('effective_noise_only_precision_incl_narrative'):.4f}`",
            ])

        lines.extend(["", "### 4.4 Paired Wilcoxon Signed-Rank & Bootstrap 95% CI"])
        lines.append("| Comparison | n | Mean Diff | 95% CI Low | 95% CI High | Wilcoxon p | Sig (p<0.05) |")
        lines.append("| :--- | ---: | ---: | ---: | ---: | ---: | :--- |")
        all_stats = {
            **eval_data.get("statistical_tests", {}),
            **eval_data.get("blind_benchmark", {}).get("statistical_tests", {}),
        }
        for k, v in all_stats.items():
            lines.append(f"| `{k}` | {v['n']} | {v['mean_diff']:+.4f} | {v['ci95_low']:+.4f} | {v['ci95_high']:+.4f} | {v['p_value']:.6f} | {v['significant_p05']} |")
        lines.append("")

    if corr_data:
        lines.extend([
            "## 5. Cross-Campaign Correlation Summary",
            f"- **Advisories Linked:** `{corr_data['advisory_count']}` | **Shared CVEs:** `{corr_data['shared_cve_count']}` | **Shared TTPs:** `{corr_data['shared_ttp_count']}` | **Shared IoCs:** `{corr_data['shared_ioc_count']}`",
            "",
        ])

    if stress_data:
        b1s = stress_data["aggregate"]["B1_Regex_Only"]
        hybs = stress_data["aggregate"]["CTI_Verify"]
        lines.extend([
            "## 6. Adversarial Noise Robustness Stress Test",
            f"- **Tested:** `{stress_data['advisories_tested']}` advisories × `{stress_data['noise_per_advisory']}` decoys + `{stress_data['malformed_stix_per_advisory']}` malformed STIX objects",
            f"- **B1 Regex-Only:** FP Injection `{b1s['avg_fp_injection_rate_pct']:.1f}%` | TP Preservation `{b1s['avg_tp_preservation_pct']:.1f}%` | STIX Rejection `{b1s['avg_schema_rejection_rate_pct']:.1f}%` | Final STIX Err `{b1s['avg_final_stix_error_rate_pct']:.1f}%`",
            f"- **CTI-Verify v4.2:** FP Injection `{hybs['avg_fp_injection_rate_pct']:.1f}%` | TP Preservation `{hybs['avg_tp_preservation_pct']:.1f}%` | STIX Rejection `{hybs['avg_schema_rejection_rate_pct']:.1f}%` | Final STIX Err `{hybs['avg_final_stix_error_rate_pct']:.1f}%`",
            "",
        ])

    content = "\n".join(lines)
    # Secret-leak hard gate: NEVER write API keys to TECH_REALITY.md
    if "sk-or-" in content:
        raise RuntimeError("SECRET LEAK BLOCKED: Detected 'sk-or-' pattern in TECH_REALITY.md output!")

    out_path = REPO_ROOT / "TECH_REALITY.md"
    out_path.write_text(content, encoding="utf-8")
    print(f"[OK] Wrote {out_path} ({out_path.stat().st_size:,} bytes) — 0 secrets detected.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
