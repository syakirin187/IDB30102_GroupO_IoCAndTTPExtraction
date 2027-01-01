"""Generate TECH_REALITY.md snapshot for CTI-Verify v3.0."""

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
    req_norm = {r.replace("-", "_") for r in req_lines} | {"torch"}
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

    pytest_out = run_cmd([sys.executable, "-m", "pytest", "-v", "04_Source_Code/tests/test_pipeline.py"])
    batch_out = run_cmd([cti_bin, "batch"])
    eval_out = run_cmd([cti_bin, "eval", "--ablation"])
    corr_out = run_cmd([cti_bin, "correlate"])
    stress_out = run_cmd([cti_bin, "stress-test"])

    eval_data = json.loads((RESULTS_DIR / "evaluation_summary.json").read_text(encoding="utf-8")) if (RESULTS_DIR / "evaluation_summary.json").exists() else {}
    corr_data = json.loads((RESULTS_DIR / "campaign_correlation" / "correlation_summary.json").read_text(encoding="utf-8")) if (RESULTS_DIR / "campaign_correlation" / "correlation_summary.json").exists() else {}
    stress_data = json.loads((RESULTS_DIR / "stress_test_summary.json").read_text(encoding="utf-8")) if (RESULTS_DIR / "stress_test_summary.json").exists() else {}

    lines: List[str] = [
        "# TECH_REALITY.md — CTI-Verify v3.0 Executed Repository Snapshot",
        "",
        f"> **Generated:** {now}  ",
        "> **Project:** `IDB30102_GroupO_ExplainableHybridCTI` / `CTI-Verify v3.0` (Mode C — Offline CPU Default)  ",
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
        "### 3.1 Offline Test Suite (`pytest`)",
        "```text", pytest_out, "```", "",
        "### 3.2 Batch Pipeline (`cti-verify batch`)",
        "```text", batch_out, "```", "",
        "### 3.3 3-Way Semantic Ablation (`cti-verify eval --ablation`)",
        "```text", eval_out, "```", "",
        "### 3.4 Cross-Campaign Correlation (`cti-verify correlate`)",
        "```text", corr_out, "```", "",
        "### 3.5 Adversarial Noise Stress Test (`cti-verify stress-test`)",
        "```text", stress_out, "```", "",
    ]

    if eval_data:
        agg = eval_data["aggregate"]
        lines.extend([
            "## 4. 3-Way Ablation Metrics & Statistical Tests (`evaluation_summary.json`)",
            f"- **Paired CISA Advisories:** `{eval_data['advisory_count']}` | **ATT&CK Techniques:** `{eval_data['kb_technique_count']}` | **LOLRMM Domains:** `{eval_data.get('lolrmm_domain_count', 0)}` | **LOLRMM Recovered:** `{eval_data.get('total_lolrmm_recovered', 0)}`",
            f"- **Effective MiniLM Verifier:** `{eval_data.get('minilm_effective_verifier')}`",
            "",
            "| System | IoC TP | IoC FP | IoC FN | IoC Precision | IoC Recall | IoC F1 | TTP Precision | TTP Recall | TTP Macro-F1 | STIX Err % | Grounding % | Avg Time (s) |",
            "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
        ])
        for key in ("B1_Regex_Only", "Mode_C_Fast_TFIDF", "Mode_C_Semantic_MiniLM"):
            if key not in agg:
                continue
            s = agg[key]
            lines.append(
                f"| **{key}** | {s['ioc_tp']} | {s['ioc_fp']} | {s['ioc_fn']} | {s['ioc_precision']:.4f} | "
                f"{s['ioc_recall']:.4f} | {s['ioc_f1']:.4f} | {s['ttp_precision']:.4f} | {s['ttp_recall']:.4f} | "
                f"{s['ttp_macro_f1']:.4f} | {s['avg_schema_error_rate_pct']:.2f}% | "
                f"{s['avg_evidence_grounding_rate_pct']:.2f}% | {s['avg_runtime_seconds']:.4f} |"
            )
        lines.extend(["", "### Paired Wilcoxon Signed-Rank & Bootstrap 95% CI"])
        lines.append("| Comparison | n | Mean Diff | 95% CI Low | 95% CI High | Wilcoxon p | Sig (p<0.05) |")
        lines.append("| :--- | ---: | ---: | ---: | ---: | ---: | :--- |")
        for k, v in eval_data.get("statistical_tests", {}).items():
            lines.append(f"| `{k}` | {v['n']} | {v['mean_diff']:+.4f} | {v['ci95_low']:+.4f} | {v['ci95_high']:+.4f} | {v['p_value']:.6f} | {v['significant_p05']} |")
        lines.append("")

    if corr_data:
        lines.extend([
            "## 5. Cross-Campaign Correlation Summary",
            f"- **Advisories Linked:** `{corr_data['advisory_count']}` | **Shared CVEs:** `{corr_data['shared_cve_count']}` | **Shared TTPs:** `{corr_data['shared_ttp_count']}` | **Shared IoCs:** `{corr_data['shared_ioc_count']}`",
            f"- **Graph:** `{corr_data['outputs']['correlation_graph']}` | **Heatmap:** `{corr_data['outputs']['heatmap_navigator']}`",
            "",
        ])

    if stress_data:
        b1s = stress_data["aggregate"]["B1_Regex_Only"]
        hybs = stress_data["aggregate"]["CTI_Verify"]
        lines.extend([
            "## 6. Adversarial Noise Robustness Stress Test",
            f"- **Tested:** `{stress_data['advisories_tested']}` advisories × `{stress_data['noise_per_advisory']}` decoys + `{stress_data['malformed_stix_per_advisory']}` malformed STIX objects",
            f"- **B1 Regex-Only:** FP Injection `{b1s['avg_fp_injection_rate_pct']:.1f}%` | TP Preservation `{b1s['avg_tp_preservation_pct']:.1f}%` | STIX Rejection `{b1s['avg_schema_rejection_rate_pct']:.1f}%` | Final STIX Err `{b1s['avg_final_stix_error_rate_pct']:.1f}%`",
            f"- **CTI-Verify v3.0:** FP Injection `{hybs['avg_fp_injection_rate_pct']:.1f}%` | TP Preservation `{hybs['avg_tp_preservation_pct']:.1f}%` | STIX Rejection `{hybs['avg_schema_rejection_rate_pct']:.1f}%` | Final STIX Err `{hybs['avg_final_stix_error_rate_pct']:.1f}%`",
            "",
        ])

    out_path = REPO_ROOT / "TECH_REALITY.md"
    out_path.write_text("\n".join(lines), encoding="utf-8")
    print(f"[OK] Wrote {out_path} ({out_path.stat().st_size:,} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
