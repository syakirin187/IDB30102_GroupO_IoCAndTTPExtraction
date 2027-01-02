"""Built-in CTI-Verify v4.6 Plugin: Offline SOAR / Slack / TheHive Webhook JSON."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any, Dict

from plugins import CTIPlugin


class SOARWebhookExporter(CTIPlugin):
    plugin_id = "soar_webhook"
    name = "SOAR Webhook Payload"
    version = "1.0.0"
    kind = "exporter"
    description = (
        "Builds a structured SOAR / Slack / TheHive alert JSON payload offline. "
        "Outbound HTTP delivery runs ONLY via explicit user action."
    )
    tab_label = "SOAR Webhook JSON"
    filename = "soar_payload.json"
    syntax = "json"

    def run(self, context: Dict[str, Any]) -> Dict[str, Any]:
        doc_id = str(context.get("doc_id") or "advisory")
        iocs = context.get("verified_iocs") or []
        ttps = context.get("verified_ttps") or []
        excluded = context.get("excluded_iocs") or []

        payload: Dict[str, Any] = {
            "schema": "cti-verify.soar.alert.v1",
            "event_type": "cti_verified_advisory",
            "doc_id": doc_id,
            "severity": "high" if len(iocs) >= 5 or len(ttps) >= 5 else "medium",
            "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "summary": {
                "verified_iocs": len(iocs),
                "excluded_benign_iocs": len(excluded),
                "verified_ttps": len(ttps),
                "verifier": context.get("verifier", "tfidf"),
                "analyst_overrides": context.get("triage_summary", {}),
            },
            "indicators": [
                {
                    "type": i.get("ioc_type"),
                    "value": i.get("value"),
                    "confidence": i.get("confidence", 1.0),
                    "verdict": i.get("verdict", "retained"),
                    "span": [i.get("start_char"), i.get("end_char")],
                    "note": i.get("analyst_note", ""),
                }
                for i in iocs[:100]
            ],
            "techniques": [
                {
                    "attack_id": t.get("attack_id"),
                    "name": t.get("name"),
                    "tactic": t.get("tactic"),
                    "confidence": t.get("confidence", 0.0),
                    "span": [t.get("start_char"), t.get("end_char")],
                }
                for t in ttps[:60]
            ],
            "delivery_mode": "offline_generated_only",
        }
        return {
            "content": json.dumps(payload, indent=2),
            "filename": self.filename,
            "syntax": self.syntax,
            "badge": "Offline JSON Ready",
        }
