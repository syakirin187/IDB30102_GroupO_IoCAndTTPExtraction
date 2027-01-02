"""Built-in CTI-Verify v4.6 Plugin: Google SecOps / Chronicle YARA-L 2.0 Exporter."""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any, Dict, List

from plugins import CTIPlugin


def _esc_yaral(val: str) -> str:
    return val.replace("\\", "\\\\").replace('"', '\\"').replace("\r", "").replace("\n", "")


class ChronicleYaraLExporter(CTIPlugin):
    plugin_id = "chronicle_yaral"
    name = "Chronicle YARA-L 2.0"
    version = "1.0.0"
    kind = "exporter"
    description = (
        "Generates Google SecOps / Chronicle YARA-L 2.0 UDM detection rules from "
        "verified IoCs and grounded MITRE ATT&CK techniques."
    )
    tab_label = "Chronicle YARA-L"
    filename = "chronicle_rule.yaral"
    syntax = "yaral"

    def run(self, context: Dict[str, Any]) -> Dict[str, Any]:
        doc_id = str(context.get("doc_id") or "advisory")
        safe_name = re.sub(r"[^A-Za-z0-9_]", "_", doc_id).strip("_") or "advisory"
        if safe_name[0].isdigit():
            safe_name = f"doc_{safe_name}"

        iocs = context.get("verified_iocs") or []
        ttps = context.get("verified_ttps") or []

        ips = sorted({str(i["value"]) for i in iocs if i.get("ioc_type") == "ipv4"})[:50]
        domains = sorted({str(i["value"]) for i in iocs if i.get("ioc_type") == "domain"})[:50]
        urls = sorted({str(i["value"]) for i in iocs if i.get("ioc_type") == "url"})[:30]
        sha256s = sorted({str(i["value"]).lower() for i in iocs if i.get("ioc_type") == "sha256"})[:40]
        md5s = sorted({str(i["value"]).lower() for i in iocs if i.get("ioc_type") == "md5"})[:40]
        ttp_ids = sorted({str(t.get("attack_id", "")).upper() for t in ttps if t.get("attack_id")})[:25]
        today = datetime.now(timezone.utc).strftime("%Y-%m-%d")

        event_clauses: List[str] = []
        if ips:
            vals = ", ".join(f'"{_esc_yaral(v)}"' for v in ips)
            event_clauses.append(f"      $e.target.ip in ({vals})")
        if domains:
            vals = ", ".join(f'"{_esc_yaral(v)}"' for v in domains)
            event_clauses.append(f"      $e.network.dns.questions.name in ({vals})")
        if urls:
            regex_alt = "|".join(re.escape(v) for v in urls[:15])
            event_clauses.append(f'      re.regex($e.target.url, `{regex_alt}`) nocase')
        if sha256s:
            vals = ", ".join(f'"{_esc_yaral(v)}"' for v in sha256s)
            event_clauses.append(f"      $e.target.file.sha256 in ({vals})")
        if md5s:
            vals = ", ".join(f'"{_esc_yaral(v)}"' for v in md5s)
            event_clauses.append(f"      $e.target.file.md5 in ({vals})")

        if not event_clauses:
            event_body = f'    $e.metadata.description = /(?i){re.escape(doc_id)}/'
        else:
            event_body = "    (\n" + " or\n".join(event_clauses) + "\n    )"

        rule = "\n".join(
            [
                f"rule cti_verify_{safe_name} {{",
                "  meta:",
                '    author = "CTI-Verify v4.6 (Chronicle YARA-L Plugin)"',
                f'    description = "Verified UDM detection for {safe_name} ({len(iocs)} IoCs, {len(ttps)} TTPs)"',
                f'    created = "{today}"',
                '    severity = "HIGH"',
                f'    mitre_attack = "{", ".join(ttp_ids) if ttp_ids else "none"}"',
                "",
                "  events:",
                event_body,
                "",
                "  outcome:",
                "    $risk_score = 80",
                "    $matched_host = array_distinct($e.principal.hostname)",
                "    $event_count = count($e.metadata.id)",
                "",
                "  condition:",
                "    $e",
                "}",
                "",
            ]
        )
        return {
            "content": rule,
            "filename": self.filename,
            "syntax": self.syntax,
            "badge": f"YARA-L 2.0 ({len(event_clauses) or 1} UDM clause)",
        }
