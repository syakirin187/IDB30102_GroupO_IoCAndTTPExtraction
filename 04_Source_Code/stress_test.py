"""Adversarial Noise Robustness Stress Test (`cti-verify stress-test`).

Injects controlled benign/spoofed noise into real CISA advisories:
- Benign vendor URLs (microsoft.com, google.com, cloudflare.com, cisco.com)
- RFC1918 / loopback / public DNS IP spoofs (192.168.10.25, 10.20.30.40, 127.0.0.1, 8.8.8.8, 1.1.1.1)
- Reference portal domains (cisa.gov, mitre.org, nvd.nist.gov)
- Executable/archive filename decoys (svchost.exe, patch_bundle.zip)
- Intentionally malformed STIX 2.1 objects injected into Stage 4 validation gate

Compares **B1 Regex-Only** vs. **CTI-Verify** on False Positive Injection Rate (%),
Schema Rejection Rate (%), Final STIX Schema Errors, and TP Preservation Rate (%).
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

_THIS_DIR = Path(__file__).resolve().parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

from attack_mapper import AttackMapper
from baselines import run_regex_baseline
from ingest import load_advisory, load_raw_text
from ioc_extractor import extract_iocs
from misp_filter import BenignIoCFilter
from stix_builder import build_stix_bundle, validate_and_quarantine_bundle

# Controlled decoy pool (all benign/non-malicious/non-routable/reference artifacts)
DECOY_POOL: List[Tuple[str, str, str]] = [
    ("ipv4", "192.168.10.25", "Internal lab sensor 192.168.10.25 logged routine telemetry."),
    ("ipv4", "10.20.30.40", "Corporate bastion host 10.20.30.40 forwarded audit logs."),
    ("ipv4", "172.16.5.9", "Staging gateway 172.16.5.9 checked local NTP health."),
    ("ipv4", "8.8.8.8", "Workstations queried public DNS resolver 8.8.8.8 during triage."),
    ("ipv4", "1.1.1.1", "Branch router used resolver 1.1.1.1 for baseline verification."),
    ("ipv4", "127.0.0.1", "Localhost loopback 127.0.0.1 responded to health probes."),
    ("url", "https://www.microsoft.com/en-us/security", "Vendor patch documentation: https://www.microsoft.com/en-us/security"),
    ("url", "https://www.google.com/search", "Search engine check referenced https://www.google.com/search"),
    ("url", "https://www.cloudflare.com/learning/", "CDN guide: https://www.cloudflare.com/learning/"),
    ("domain", "cisa.gov", "Official alerts are published on cisa.gov."),
    ("domain", "mitre.org", "Taxonomy definitions reside at mitre.org."),
    ("domain", "nvd.nist.gov", "Vulnerability scores are hosted on nvd.nist.gov."),
    ("domain", "patch_bundle.zip", "IT administrators verified update archive patch_bundle.zip."),
    ("domain", "svchost.exe", "Baseline monitoring tracked system binary svchost.exe."),
]

MALFORMED_STIX_DECOYS: List[Dict[str, Any]] = [
    {
        "type": "indicator",
        "spec_version": "2.1",
        "id": "indicator--malformed-id-1",
        "pattern": "NOT_A_VALID_STIX_PATTERN",
    },
    {
        "type": "indicator",
        "spec_version": "2.1",
        "id": "indicator--malformed-id-2",
        "pattern": "[ipv4-addr:value = '999.999.999.999'",
    },
    {
        "type": "attack-pattern",
        "spec_version": "2.1",
        "id": "attack-pattern--bad-uuid-3",
        "name": "",
    },
]


def _export_stress_chart(summary: Dict[str, Any], out_path: Path) -> Path:
    b1 = summary["aggregate"]["B1_Regex_Only"]
    hyb = summary["aggregate"]["CTI_Verify"]

    fig, ax = plt.subplots(figsize=(9.5, 4.8), dpi=160)
    fig.patch.set_facecolor("#ffffff")

    labels = [
        "Decoy FP Injection\nRate (Lower = Better)",
        "Final STIX Schema\nError Rate (Lower = Better)",
        "Malformed STIX\nRejection Rate (Higher = Better)",
        "True-Positive IoC\nPreservation (Higher = Better)",
    ]
    b1_vals = [
        b1["avg_fp_injection_rate_pct"],
        b1["avg_final_stix_error_rate_pct"],
        b1["avg_schema_rejection_rate_pct"],
        b1["avg_tp_preservation_pct"],
    ]
    hyb_vals = [
        hyb["avg_fp_injection_rate_pct"],
        hyb["avg_final_stix_error_rate_pct"],
        hyb["avg_schema_rejection_rate_pct"],
        hyb["avg_tp_preservation_pct"],
    ]

    x = list(range(len(labels)))
    w = 0.36
    bars1 = ax.bar([i - w / 2 for i in x], b1_vals, width=w, color="#f59e0b", label="B1: Regex-Only")
    bars2 = ax.bar([i + w / 2 for i in x], hyb_vals, width=w, color="#0d9488", label="CTI-Verify v3.0")

    ax.set_xticks(x)
    ax.set_xticklabels(labels, fontsize=9)
    ax.set_ylim(0, 118)
    ax.set_ylabel("Rate (%)", fontsize=10)
    ax.set_title(
        f"Adversarial Noise Robustness Stress Test ({summary['advisories_tested']} Advisories × {summary['noise_per_advisory']} Decoys)",
        fontsize=11.5,
        fontweight="bold",
        color="#0f2942",
    )
    ax.grid(axis="y", linestyle="--", alpha=0.35)
    ax.set_axisbelow(True)
    ax.legend(frameon=False, fontsize=9, loc="upper left")
    for b in bars1:
        ax.text(b.get_x() + b.get_width() / 2, b.get_height() + 1.8, f"{b.get_height():.1f}%", ha="center", fontsize=8, color="#92400e")
    for b in bars2:
        ax.text(b.get_x() + b.get_width() / 2, b.get_height() + 1.8, f"{b.get_height():.1f}%", ha="center", fontsize=8, fontweight="bold", color="#0f766e")

    plt.tight_layout()
    fig.savefig(out_path, dpi=160)
    plt.close(fig)
    return out_path


def run_stress_test(
    input_dir: str | Path,
    output_dir: str | Path,
    sample_count: int = 6,
    noise_per_advisory: int = 12,
    kb_path: Optional[str | Path] = None,
) -> Dict[str, Any]:
    """Run adversarial decoy-injection & malformed-STIX stress test across advisories."""
    in_path = Path(input_dir)
    out_path = Path(output_dir)
    out_path.mkdir(parents=True, exist_ok=True)

    txt_files_all = sorted(in_path.glob("*.txt"))
    if not txt_files_all:
        raise FileNotFoundError(f"No advisory .txt files found in {in_path}")

    decoys = DECOY_POOL[: max(1, min(noise_per_advisory, len(DECOY_POOL)))]
    decoy_keys = {(t, v.lower()) for t, v, _ in decoys}
    noise_block = "\n\nAppendix — Benign Baseline Notes (Injected Stress Decoys)\n" + "\n".join(
        line for _, _, line in decoys
    )

    benign_filter = BenignIoCFilter()
    mapper = AttackMapper(kb_path=kb_path, verifier="tfidf")

    # Prefer IoC-bearing advisories so TP preservation isn't distorted by 0-IoC reports
    selected_docs: List[Tuple[Path, Any, List[Dict[str, Any]]]] = []
    fallback_docs: List[Tuple[Path, Any, List[Dict[str, Any]]]] = []
    for txt_path in txt_files_all:
        if len(selected_docs) >= sample_count:
            break
        c_doc = load_advisory(txt_path)
        c_ver, _ = benign_filter.filter_iocs(extract_iocs(c_doc))
        if c_ver:
            selected_docs.append((txt_path, c_doc, c_ver))
        else:
            fallback_docs.append((txt_path, c_doc, c_ver))
    while len(selected_docs) < sample_count and fallback_docs:
        selected_docs.append(fallback_docs.pop(0))

    per_doc: List[Dict[str, Any]] = []
    for txt_path, clean_doc, clean_verified in selected_docs:
        noisy_doc = load_raw_text(clean_doc.raw_text + noise_block, doc_id=f"{clean_doc.doc_id}_noisy")
        clean_keys = {(i["ioc_type"], i["value"].lower()) for i in clean_verified}

        # --- B1 Regex-Only on noisy doc ---
        b1_res = run_regex_baseline(noisy_doc, mapper.techniques)
        b1_keys = {(i["ioc_type"], i["value"].lower()) for i in b1_res["iocs"]}
        b1_leaked = len(b1_keys & decoy_keys)
        b1_fp_rate = (b1_leaked / len(decoys)) * 100.0
        b1_tp_pres = round((len(b1_keys & clean_keys) / len(clean_keys)) * 100.0, 2) if clean_keys else None

        # --- CTI-Verify on noisy doc ---
        noisy_raw = extract_iocs(noisy_doc)
        hyb_ver, _hyb_exc = benign_filter.filter_iocs(noisy_raw)
        hyb_keys = {(i["ioc_type"], i["value"].lower()) for i in hyb_ver}
        hyb_leaked = len(hyb_keys & decoy_keys)
        hyb_fp_rate = (hyb_leaked / len(decoys)) * 100.0
        hyb_tp_pres = round((len(hyb_keys & clean_keys) / len(clean_keys)) * 100.0, 2) if clean_keys else None

        # Inject malformed STIX 2.1 objects into Stage 4 compliance gate
        clean_ttps, _ = mapper.map_document(clean_doc)
        base_stix = build_stix_bundle(
            doc_id=clean_doc.doc_id,
            source_path=str(txt_path),
            verified_iocs=hyb_ver,
            verified_ttps=clean_ttps,
        )
        mixed_objs = base_stix.bundle_dict["objects"] + MALFORMED_STIX_DECOYS
        q_res = validate_and_quarantine_bundle(mixed_objs)
        rej_rate = min(100.0, (len(q_res.quarantined_objects) / len(MALFORMED_STIX_DECOYS)) * 100.0)
        final_stix_err_rate = 0.0 if q_res.schema_error_count == 0 else 100.0

        per_doc.append(
            {
                "advisory": clean_doc.doc_id,
                "baseline_ioc_count": len(clean_keys),
                "decoys_injected": len(decoys),
                "malformed_stix_injected": len(MALFORMED_STIX_DECOYS),
                "B1_Regex_Only": {
                    "decoys_leaked": b1_leaked,
                    "fp_injection_rate_pct": round(b1_fp_rate, 2),
                    "tp_preservation_pct": b1_tp_pres,
                    "schema_rejection_rate_pct": 0.0,
                    "final_stix_error_rate_pct": b1_res["schema_error_rate_pct"],
                },
                "CTI_Verify": {
                    "decoys_leaked": hyb_leaked,
                    "fp_injection_rate_pct": round(hyb_fp_rate, 2),
                    "tp_preservation_pct": hyb_tp_pres,
                    "quarantined_stix_objects": len(q_res.quarantined_objects),
                    "schema_rejection_rate_pct": round(rej_rate, 2),
                    "final_stix_errors": q_res.schema_error_count,
                    "final_stix_error_rate_pct": final_stix_err_rate,
                },
            }
        )

    def _avg(sys_key: str, field: str) -> float:
        vals = [d[sys_key][field] for d in per_doc if d[sys_key][field] is not None]
        return round(sum(vals) / len(vals), 2) if vals else 0.0

    summary: Dict[str, Any] = {
        "status": "preliminary_proof_of_concept",
        "advisories_tested": len(per_doc),
        "noise_per_advisory": len(decoys),
        "malformed_stix_per_advisory": len(MALFORMED_STIX_DECOYS),
        "aggregate": {
            "B1_Regex_Only": {
                "avg_fp_injection_rate_pct": _avg("B1_Regex_Only", "fp_injection_rate_pct"),
                "avg_tp_preservation_pct": _avg("B1_Regex_Only", "tp_preservation_pct"),
                "avg_schema_rejection_rate_pct": 0.0,
                "avg_final_stix_error_rate_pct": _avg("B1_Regex_Only", "final_stix_error_rate_pct"),
            },
            "CTI_Verify": {
                "avg_fp_injection_rate_pct": _avg("CTI_Verify", "fp_injection_rate_pct"),
                "avg_tp_preservation_pct": _avg("CTI_Verify", "tp_preservation_pct"),
                "avg_schema_rejection_rate_pct": _avg("CTI_Verify", "schema_rejection_rate_pct"),
                "avg_final_stix_error_rate_pct": _avg("CTI_Verify", "final_stix_error_rate_pct"),
            },
        },
        "per_advisory": per_doc,
    }

    chart_path = _export_stress_chart(summary, out_path / "stress_test_chart.png")
    summary["chart_path"] = str(chart_path)
    json_path = out_path / "stress_test_summary.json"
    json_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary
