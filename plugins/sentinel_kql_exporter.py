"""Built-in CTI-Verify v4.6 Plugin: Microsoft Sentinel KQL Hunting Queries."""

from __future__ import annotations

from typing import Any, Dict, List

from plugins import CTIPlugin


def _kql_list(values: List[str]) -> str:
    escaped = [v.replace('"', '\\"') for v in values]
    return ", ".join(f'"{v}"' for v in escaped)


class SentinelKQLExporter(CTIPlugin):
    plugin_id = "sentinel_kql"
    name = "Microsoft Sentinel KQL"
    version = "1.0.0"
    kind = "exporter"
    description = (
        "Generates ready-to-run KQL hunting queries across DeviceNetworkEvents, "
        "DeviceFileEvents, and CommonSecurityLog from verified IoCs, CVEs, and ATT&CK tags."
    )
    tab_label = "Sentinel KQL"
    filename = "sentinel_hunting.kql"
    syntax = "kql"

    def run(self, context: Dict[str, Any]) -> Dict[str, Any]:
        doc_id = str(context.get("doc_id") or "advisory")
        iocs = context.get("verified_iocs") or []
        ttps = context.get("verified_ttps") or []

        ips = sorted({str(i["value"]) for i in iocs if i.get("ioc_type") == "ipv4"})
        domains = sorted({str(i["value"]) for i in iocs if i.get("ioc_type") == "domain"})
        urls = sorted({str(i["value"]) for i in iocs if i.get("ioc_type") == "url"})
        sha256s = sorted({str(i["value"]).lower() for i in iocs if i.get("ioc_type") == "sha256"})
        md5s = sorted({str(i["value"]).lower() for i in iocs if i.get("ioc_type") == "md5"})
        sha1s = sorted({str(i["value"]).lower() for i in iocs if i.get("ioc_type") == "sha1"})
        cves = sorted({str(i["value"]).upper() for i in iocs if i.get("ioc_type") == "cve"})
        ttp_ids = sorted({str(t.get("attack_id", "")).upper() for t in ttps if t.get("attack_id")})

        lines: List[str] = [
            f"// Microsoft Sentinel KQL Hunting Pack — {doc_id}",
            "// Generated offline by CTI-Verify v4.6 (Sentinel KQL Plugin)",
            f"// MITRE ATT&CK: {', '.join(ttp_ids[:20]) if ttp_ids else 'None mapped'}",
            f"// Referenced CVEs: {', '.join(cves[:15]) if cves else 'None'}",
            "",
        ]

        if ips or domains or urls:
            lines.append("// 1. Endpoint Network Activity (Microsoft Defender for Endpoint)")
            if ips:
                lines.append(f"let MaliciousIPs = dynamic([{_kql_list(ips[:80])}]);")
            if domains:
                lines.append(f"let MaliciousDomains = dynamic([{_kql_list(domains[:80])}]);")
            if urls:
                lines.append(f"let MaliciousURLs = dynamic([{_kql_list(urls[:60])}]);")
            clauses: List[str] = []
            if ips:
                clauses.append("RemoteIP in (MaliciousIPs)")
            if domains:
                clauses.append("RemoteUrl has_any (MaliciousDomains)")
            if urls:
                clauses.append("RemoteUrl has_any (MaliciousURLs)")
            lines.extend(
                [
                    "DeviceNetworkEvents",
                    "| where Timestamp > ago(30d)",
                    f"| where {' or '.join(clauses)}",
                    "| project Timestamp, DeviceName, InitiatingProcessAccountName, InitiatingProcessFileName, RemoteIP, RemotePort, RemoteUrl",
                    "| sort by Timestamp desc",
                    "",
                ]
            )

        if ips or domains:
            lines.append("// 2. Firewall / Proxy Telemetry (CommonSecurityLog)")
            csl_clauses: List[str] = []
            if ips:
                csl_clauses.append(f"DestinationIP in ({_kql_list(ips[:80])})")
            if domains:
                csl_clauses.append(f"RequestURL has_any ({_kql_list(domains[:80])})")
            lines.extend(
                [
                    "CommonSecurityLog",
                    "| where TimeGenerated > ago(30d)",
                    f"| where {' or '.join(csl_clauses)}",
                    "| project TimeGenerated, DeviceVendor, SourceIP, DestinationIP, DestinationPort, RequestURL, DeviceAction",
                    "| sort by TimeGenerated desc",
                    "",
                ]
            )

        if sha256s or md5s or sha1s:
            lines.append("// 3. File Hash Hunting (DeviceFileEvents)")
            h_clauses: List[str] = []
            if sha256s:
                h_clauses.append(f"SHA256 in~ ({_kql_list(sha256s[:80])})")
            if md5s:
                h_clauses.append(f"MD5 in~ ({_kql_list(md5s[:80])})")
            if sha1s:
                h_clauses.append(f"SHA1 in~ ({_kql_list(sha1s[:80])})")
            lines.extend(
                [
                    "DeviceFileEvents",
                    "| where Timestamp > ago(30d)",
                    f"| where {' or '.join(h_clauses)}",
                    "| project Timestamp, DeviceName, FileName, FolderPath, SHA256, MD5, InitiatingProcessAccountName",
                    "| sort by Timestamp desc",
                    "",
                ]
            )

        if cves:
            lines.extend(
                [
                    "// 4. Vulnerability Exposure Check (DeviceTvmSoftwareVulnerabilities)",
                    "DeviceTvmSoftwareVulnerabilities",
                    f"| where CveId in ({_kql_list(cves[:50])})",
                    "| project DeviceName, OSPlatform, SoftwareVendor, SoftwareName, CveId, VulnerabilitySeverityLevel",
                    "",
                ]
            )

        if not (ips or domains or urls or sha256s or md5s or sha1s or cves):
            lines.extend(
                [
                    "// No active verified IoCs remain after filtering / analyst overrides.",
                    f'SecurityAlert | where AlertName contains "{doc_id}" | take 50',
                    "",
                ]
            )

        return {
            "content": "\n".join(lines),
            "filename": self.filename,
            "syntax": self.syntax,
            "badge": f"Sentinel KQL ({len(iocs)} IoCs)",
        }
