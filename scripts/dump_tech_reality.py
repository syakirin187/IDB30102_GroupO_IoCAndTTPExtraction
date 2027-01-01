"""Generate TECH_REALITY.md snapshot for CTI-Verify v4.3 (with secret-leak guard)."""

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
    eval_out = run_cmd([cti_bin, "eval", "--ablation", "--blind", "--llm-baseline"])
    holdout_out = run_cmd([cti_bin, "eval", "--holdout"])

    eval_data = json.loads((RESULTS_DIR / "evaluation_summary.json").read_text(encoding="utf-8")) if (RESULTS_DIR / "evaluation_summary.json").exists() else {}
    holdout_data = json.loads((RESULTS_DIR / "holdout_evaluation.json").read_text(encoding="utf-8")) if (RESULTS_DIR / "holdout_evaluation.json").exists() else {}

    lines: List[str] = [
        "# TECH_REALITY.md — CTI-Verify v4.3 Scientific Integrity & Holdout Audit Snapshot",
        "",
        f"> **Generated:** {now}  ",
        "> **Project:** `IDB30102_GroupO_ExplainableHybridCTI` / `CTI-Verify v4.3` (Frozen Engine, Zero-Peeking Auto-Regime, Full-Context B2, Unseen Holdouts)  ",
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
        "```",
        "",
        "## 3. Executed Verification Commands",
        "### 3.1 Environment Doctor (`cti-verify doctor`)",
        "```text", doctor_out, "```", "",
        "### 3.2 Full Test Suite (`pytest`, 39 tests incl. zero-peeking, B2 full-context, holdout, FP CSV, live HTTP & Streamlit smokes)",
        "```text", pytest_out, "```", "",
        "### 3.3 Development Dual Benchmark (`cti-verify eval --ablation --blind --llm-baseline`)",
        "```text", eval_out, "```", "",
        "### 3.4 Zero-Touch Unseen Holdout Evaluation (`cti-verify eval --holdout`)",
        "```text", holdout_out, "```", "",
    ]

    if eval_data:
        agg = eval_data["aggregate"]
        lines.extend([
            "## 4. Development Set Results (17 Advisories, Zero-Peeking Auto-Regime)",
            f"- **Auto Regime Selector:** `{eval_data.get('auto_regime_selector')}` | **B2 Status:** `{eval_data.get('b2_llm_status')}` | **Mode D Status:** `{eval_data.get('mode_d_llm_status')}`",
            f"- **B2 Hallucinated TTPs:** 16k=`{eval_data.get('b2_hallucinated_ttps_total', 0)}`, Full120k=`{eval_data.get('b2_full_hallucinated_ttps_total', 0)}` | **Mode D Hallucinations Rejected:** `{eval_data.get('mode_d_hallucinations_rejected_total', 0)}`",
            f"- **FP Taxonomy Sample CSV:** `{eval_data.get('fp_taxonomy_audit_sample')}`",
            "",
            "### 4.1 Standard CISA Benchmark (With Explicit IDs)",
            "| System | IoC TP | IoC FP | IoC Precision | IoC F1 | TTP P | TTP R | Strict F1 | Parent F1 | STIX Err % | Grounding % | Avg Time (s) |",
            "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
        ])
        for key in ("B1_Regex_Only", "B2_ZeroShot_Nemotron_16k", "B2_ZeroShot_Nemotron_FullContext", "Mode_C_Fast_TFIDF", "Mode_C_Semantic_MiniLM", "Mode_C_ATTACK_BERT", "Mode_D_Hybrid_Nemotron"):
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
                "### 4.2 Blind-Prose Benchmark (0 Anchors -> Automatic `prose_inference` Regime)",
                "| System | TTP P | TTP R | Strict F1 | Parent F1 | Grounding % | Avg Time (s) |",
                "| :--- | ---: | ---: | ---: | ---: | ---: | ---: |",
            ])
            for key in ("B1_Blind_Regex", "B2_Blind_ZeroShot_Nemotron_16k", "B2_Blind_ZeroShot_Nemotron_FullContext", "Mode_C_Fast_TFIDF_Blind", "Mode_C_Semantic_MiniLM_Blind", "Mode_C_ATTACK_BERT_Blind", "Mode_C_SecureBERT2_Rerank_Blind", "Mode_D_Hybrid_Nemotron_Blind"):
                if key not in bagg:
                    continue
                s = bagg[key]
                lines.append(
                    f"| **{key}** | {s['ttp_precision']:.4f} | {s['ttp_recall']:.4f} | {s['ttp_macro_f1']:.4f} | "
                    f"{s.get('parent_ttp_macro_f1', s['ttp_macro_f1']):.4f} | {s['avg_evidence_grounding_rate_pct']:.2f}% | {s['avg_runtime_seconds']:.4f} |"
                )

        lines.extend(["", "### 4.3 Paired Wilcoxon Signed-Rank & Bootstrap 95% CI"])
        lines.append("| Comparison | n | Mean Diff | 95% CI Low | 95% CI High | Wilcoxon p | Sig (p<0.05) |")
        lines.append("| :--- | ---: | ---: | ---: | ---: | ---: | :--- |")
        all_stats = {
            **eval_data.get("statistical_tests", {}),
            **eval_data.get("blind_benchmark", {}).get("statistical_tests", {}),
        }
        for k, v in all_stats.items():
            lines.append(f"| `{k}` | {v['n']} | {v['mean_diff']:+.4f} | {v['ci95_low']:+.4f} | {v['ci95_high']:+.4f} | {v['p_value']:.6f} | {v['significant_p05']} |")
        lines.append("")

    if holdout_data:
        cg = holdout_data.get("compiler_gates_cisa_holdout", {})
        lines.extend([
            "## 5. Zero-Touch Unseen Holdout Generalization (`holdout_evaluation.json`)",
            f"- **Frozen Engine:** `{holdout_data.get('frozen_engine')}` | **Unseen CISA Pairs:** `{holdout_data.get('cisa_holdout_count')}` | **Non-CISA Reports:** `{holdout_data.get('non_cisa_holdout_count')}`",
            f"- **Compiler Gates (CISA Holdout):** STIX `{cg.get('stix_ok')}/{cg.get('total')}`, YARA-X `{cg.get('yara_x_ok')}/{cg.get('total')}`, pySigma `{cg.get('sigma_ok')}/{cg.get('total')}` | **B2 Full Hallucinated TTPs:** `{holdout_data.get('b2_full_hallucinated_ttps_total', 0)}`",
            "",
            "### 5.1 Unseen Paired CISA Holdout — Standard",
            "| System | IoC P | IoC F1 | TTP P | TTP R | Strict F1 | Parent F1 | STIX Err % | Grounding % |",
            "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
        ])
        for k, s in holdout_data.get("cisa_holdout", {}).get("standard", {}).items():
            lines.append(
                f"| **{k}** | {s['ioc_precision']:.4f} | {s['ioc_f1']:.4f} | {s['ttp_precision']:.4f} | {s['ttp_recall']:.4f} | "
                f"{s['ttp_macro_f1']:.4f} | {s['parent_ttp_macro_f1']:.4f} | {s['avg_schema_error_rate_pct']:.2f}% | {s['avg_evidence_grounding_rate_pct']:.2f}% |"
            )
        lines.extend([
            "",
            "### 5.2 Unseen Paired CISA Holdout — Blind-Prose (Auto `prose_inference`)",
            "| System | TTP P | TTP R | Strict F1 | Parent F1 | Grounding % |",
            "| :--- | ---: | ---: | ---: | ---: | ---: |",
        ])
        for k, s in holdout_data.get("cisa_holdout", {}).get("blind", {}).items():
            lines.append(
                f"| **{k}** | {s['ttp_precision']:.4f} | {s['ttp_recall']:.4f} | {s['ttp_macro_f1']:.4f} | {s['parent_ttp_macro_f1']:.4f} | {s['avg_evidence_grounding_rate_pct']:.2f}% |"
            )
        lines.extend([
            "",
            "### 5.3 Non-CISA Cross-Agency Reports",
            "| Report | Agency | Regime | IoCs | Filtered | TTPs | STIX Err | YARA-X | pySigma | Grounding % |",
            "| :--- | :--- | :--- | ---: | ---: | ---: | ---: | :--- | :--- | ---: |",
        ])
        for r in holdout_data.get("non_cisa_holdout", []):
            lines.append(
                f"| **{r['doc_id']}** | {r['agency']} | `{r['regime_selected']}` | {r['verified_iocs']} | {r['filtered_benign']} | "
                f"{r['verified_ttps']} | {r['stix_errors']} | {'OK' if r['yara_x_compiled'] else 'ERR'} | {'OK' if r['sigma_compiled'] else 'ERR'} | {r['grounding_pct']:.1f}% |"
            )
        lines.append("")

    content = "\n".join(lines)
    if "sk-or-" in content:
        raise RuntimeError("SECRET LEAK BLOCKED: Detected 'sk-or-' pattern in TECH_REALITY.md!")

    out_path = REPO_ROOT / "TECH_REALITY.md"
    out_path.write_text(content, encoding="utf-8")
    print(f"[OK] Wrote {out_path} ({out_path.stat().st_size:,} bytes) — 0 secrets detected.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
