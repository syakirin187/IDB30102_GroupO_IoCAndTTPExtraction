"""Generate TECH_REALITY.md snapshot for Stage 3 proposal/slides handoff."""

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


def build_tree(base: Path, max_depth: int = 3) -> List[str]:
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
                lines.append(f"{prefix}{conn}{entry.name}/")
                ext = "    " if i == len(entries) - 1 else "│   "
                _walk(entry, prefix + ext, depth + 1)
            else:
                size = entry.stat().st_size
                lines.append(f"{prefix}{conn}{entry.name} ({size:,} bytes)")

    _walk(base, "", 1)
    return lines


def get_installed_versions() -> List[str]:
    req_lines = [
        line.strip().split("==")[0].split(">=")[0].split("<")[0].strip().lower()
        for line in (REPO_ROOT / "requirements.txt").read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    req_norm = {r.replace("-", "_") for r in req_lines}
    proc = subprocess.run(
        [sys.executable, "-m", "pip", "freeze"],
        capture_output=True,
        text=True,
        check=False,
    )
    matched: List[str] = []
    for line in proc.stdout.splitlines():
        if "==" not in line:
            continue
        pkg = line.split("==", 1)[0].strip().lower()
        if pkg in req_lines or pkg.replace("-", "_") in req_norm:
            matched.append(line.strip())
    return sorted(matched, key=str.lower)


def run_cmd(cmd: List[str]) -> str:
    proc = subprocess.run(
        cmd,
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    out = (proc.stdout + "\n" + proc.stderr).strip()
    return f"$ {' '.join(cmd)}\n(exit={proc.returncode})\n{out}"


def main() -> int:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    py_ver = platform.python_version()
    pkg_versions = get_installed_versions()

    # Prefer installed `cti-verify` console script inside the active venv
    cti_bin = str(Path(sys.executable).parent / "cti-verify.exe")
    if not Path(cti_bin).exists():
        cti_bin = shutil.which("cti-verify") or "cti-verify"

    pytest_out = run_cmd(
        [sys.executable, "-m", "pytest", "-v", "04_Source_Code/tests/test_pipeline.py"]
    )
    batch_out = run_cmd(
        [
            cti_bin,
            "batch",
            "--input-dir",
            "05_Data_or_Sample_Input/advisories",
            "--output-dir",
            "06_Results_or_Expected_Output",
        ]
    )
    eval_out = run_cmd(
        [
            cti_bin,
            "eval",
            "--input-dir",
            "05_Data_or_Sample_Input/advisories",
            "--output-dir",
            "06_Results_or_Expected_Output",
        ]
    )

    eval_json_path = RESULTS_DIR / "evaluation_summary.json"
    eval_data = json.loads(eval_json_path.read_text(encoding="utf-8")) if eval_json_path.exists() else {}

    # Sample validated STIX 2.1 bundle (truncated)
    stix_files = sorted((RESULTS_DIR / "stix_bundles").glob("*.json"))
    stix_sample = ""
    if stix_files:
        raw_stix = json.loads(stix_files[0].read_text(encoding="utf-8"))
        sample_obj = {
            "type": raw_stix.get("type"),
            "id": raw_stix.get("id"),
            "total_objects": len(raw_stix.get("objects", [])),
            "sample_objects_first_3": raw_stix.get("objects", [])[:3],
        }
        stix_sample = json.dumps(sample_obj, indent=2)

    # Sample excluded benign IoCs from audit_logs
    audit_files = sorted((RESULTS_DIR / "audit_logs").glob("*_audit.json"))
    benign_sample = ""
    for af in audit_files:
        ad = json.loads(af.read_text(encoding="utf-8"))
        if ad.get("excluded_iocs"):
            sample_aud = {
                "doc_id": ad["doc_id"],
                "counts": ad["counts"],
                "sample_excluded_iocs_first_5": ad["excluded_iocs"][:5],
            }
            benign_sample = json.dumps(sample_aud, indent=2)
            break

    lines: List[str] = [
        "# TECH_REALITY.md — CTI-Verify Executed Repository Snapshot",
        "",
        f"> **Generated:** {now}  ",
        "> **Project:** `IDB30102_GroupO_ExplainableHybridCTI` / `CTI-Verify v2.0` (Mode C — Offline CPU Default)  ",
        "> **Status Label:** Preliminary Proof-of-Concept / Expected Outputs",
        "",
        "## 1. Environment & Installed Package Versions",
        f"- **Python:** `{py_ver}` (`{sys.executable}`)",
        f"- **CLI Entrypoint:** `{cti_bin}`",
        "- **OS:** " + platform.platform(),
        "",
        "```text",
        *pkg_versions,
        "```",
        "",
        "## 2. Repository Directory Tree",
        "```text",
        *build_tree(SRC_DIR),
        *build_tree(DATA_DIR),
        *build_tree(RESULTS_DIR),
        *build_tree(REPO_ROOT / "scripts"),
        "```",
        "",
        "## 3. Executed Verification Commands & Output",
        "### 3.1 Offline Test Suite (`pytest`)",
        "```text",
        pytest_out,
        "```",
        "",
        "### 3.2 End-to-End Batch Pipeline (`cti-verify batch`)",
        "```text",
        batch_out,
        "```",
        "",
        "### 3.3 Comparative Evaluation (`cti-verify eval`)",
        "```text",
        eval_out,
        "```",
        "",
    ]

    if eval_data:
        b1 = eval_data["aggregate"]["B1_Regex_Only"]
        hyb = eval_data["aggregate"]["Proposed_Hybrid"]
        cmp_m = eval_data["aggregate"]["comparison"]
        lines.extend(
            [
                "## 4. Dataset Summary (Paired Public CISA Advisories)",
                "| Advisory | STIX Ground Truth | GT IoCs | GT IoCs in Text (Refanged) | GT Enterprise TTPs | GT ICS TTPs | Benign IoCs Filtered |",
                "| :--- | :--- | ---: | ---: | ---: | ---: | ---: |",
            ]
        )
        for row in eval_data.get("per_advisory", []):
            lines.append(
                f"| `{row['advisory']}` | `{row['stix_ground_truth']}` | {row['gt_ioc_count']} | "
                f"{row['gt_ioc_in_text_count']} | {row['gt_enterprise_ttp_count']} | "
                f"{row['gt_ics_ttp_count']} | {row['benign_iocs_filtered']} |"
            )
        lines.extend(
            [
                "",
                "## 5. Aggregate RO3 Metrics (`evaluation_summary.json`)",
                f"- **ATT&CK KB:** `{eval_data.get('kb_path')}` ({eval_data.get('kb_technique_count')} techniques)",
                f"- **Verifier:** `{eval_data.get('verifier')}` | **TTP Threshold:** `{eval_data.get('ttp_threshold')}` | **Cosine Floor:** `{eval_data.get('min_cosine', 0.25)}` | **B2 LLM:** `{eval_data.get('b2_llm_status')}`",
                f"- **Benchmark Chart:** `{eval_data.get('benchmark_chart', '06_Results_or_Expected_Output/benchmark_comparison.png')}`",
                "",
                "| System | IoC TP | IoC FP | IoC FN | IoC Precision | IoC Recall | IoC F1 | IoC Macro-F1 | TTP Precision | TTP Recall | TTP Macro-F1 | STIX 2.1 Errors | STIX Err Rate (%) | Grounding (%) | Avg Runtime (s) |",
                "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
                f"| **B1 Regex-Only** | {b1['ioc_tp']} | {b1['ioc_fp']} | {b1['ioc_fn']} | {b1['ioc_precision']:.4f} | {b1['ioc_recall']:.4f} | {b1['ioc_f1']:.4f} | {b1['ioc_macro_f1']:.4f} | {b1['ttp_precision']:.4f} | {b1['ttp_recall']:.4f} | {b1['ttp_macro_f1']:.4f} | {b1['total_schema_errors']} | {b1['avg_schema_error_rate_pct']:.2f}% | {b1['avg_evidence_grounding_rate_pct']:.2f}% | {b1['avg_runtime_seconds']:.4f} |",
                f"| **Proposed Hybrid** | {hyb['ioc_tp']} | {hyb['ioc_fp']} | {hyb['ioc_fn']} | {hyb['ioc_precision']:.4f} | {hyb['ioc_recall']:.4f} | {hyb['ioc_f1']:.4f} | {hyb['ioc_macro_f1']:.4f} | {hyb['ttp_precision']:.4f} | {hyb['ttp_recall']:.4f} | {hyb['ttp_macro_f1']:.4f} | {hyb['total_schema_errors']} | {hyb['avg_schema_error_rate_pct']:.2f}% | {hyb['avg_evidence_grounding_rate_pct']:.2f}% | {hyb['avg_runtime_seconds']:.4f} |",
                "",
                f"- **IoC Precision Gain (Absolute):** `{cmp_m['ioc_precision_gain_abs_pct']:+.2f} percentage points`",
                f"- **Unsupported-IoC FP Reduction (Relative):** `{cmp_m['unsupported_ioc_fp_reduction_pct']:.2f}%`",
                f"- **STIX 2.1 Schema Error Rate Reduction:** `{cmp_m['stix21_schema_error_reduction_pct']:.2f} percentage points`",
                "",
            ]
        )

    lines.extend(
        [
            "## 6. Sample Validated STIX 2.1 Bundle (Truncated)",
            f"Source file: `{stix_files[0].name if stix_files else 'N/A'}`",
            "```json",
            stix_sample,
            "```",
            "",
            "## 7. Sample Quarantined Benign IoCs (`audit_logs/`)",
            "```json",
            benign_sample,
            "```",
            "",
        ]
    )

    out_path = REPO_ROOT / "TECH_REALITY.md"
    out_path.write_text("\n".join(lines), encoding="utf-8")
    print(f"[OK] Wrote {out_path} ({out_path.stat().st_size:,} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
