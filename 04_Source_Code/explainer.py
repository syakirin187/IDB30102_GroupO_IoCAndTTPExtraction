"""Stage 3: Evidence-Span Attribution & Jinja2 Explainable Analyst HTML Report.

Guarantees 100% evidence-grounding (`0 <= start_char < end_char <= len(raw_text)`)
and renders a self-contained HTML report with color-coded inline source spans.
"""

from __future__ import annotations

import html
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Tuple

from jinja2 import Environment, FileSystemLoader, select_autoescape

from attack_mapper import MappedTTP
from ingest import AdvisoryDocument

TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"


def verify_grounding(
    raw_text: str,
    verified_iocs: List[Dict[str, Any]],
    verified_ttps: List[MappedTTP | Dict[str, Any]],
) -> Tuple[float, List[str]]:
    """Assert every retained IoC and TTP links to a valid `[start_char, end_char]` span."""
    text_len = len(raw_text)
    total = len(verified_iocs) + len(verified_ttps)
    if total == 0:
        return 100.0, []

    valid = 0
    errors: List[str] = []

    for item in verified_iocs:
        s = item.get("start_char", -1)
        e = item.get("end_char", -1)
        if isinstance(s, int) and isinstance(e, int) and 0 <= s < e <= text_len:
            valid += 1
        else:
            errors.append(f"Invalid IoC span for {item.get('value')}: [{s}, {e}] (len={text_len})")

    for ttp in verified_ttps:
        d = ttp.to_dict() if hasattr(ttp, "to_dict") else ttp
        s = d.get("start_char", -1)
        e = d.get("end_char", -1)
        if isinstance(s, int) and isinstance(e, int) and 0 <= s < e <= text_len:
            valid += 1
        else:
            errors.append(f"Invalid TTP span for {d.get('attack_id')}: [{s}, {e}] (len={text_len})")

    rate = (valid / total) * 100.0
    return round(rate, 2), errors


def build_highlighted_html(
    raw_text: str,
    verified_iocs: List[Dict[str, Any]],
    excluded_iocs: List[Dict[str, Any]],
    verified_ttps: List[MappedTTP | Dict[str, Any]],
) -> str:
    """Build non-overlapping HTML highlights over `raw_text`.

    Priority:
      1. Verified IoC (blue)
      2. Excluded benign IoC (amber strikethrough + MISP tooltip)
      3. Verified ATT&CK TTP evidence sentence (teal)
    """
    text_len = len(raw_text)
    events: List[Tuple[int, int, int, str, str]] = []  # (start, end, priority, css_class, tooltip)

    for ioc in verified_iocs:
        s, e = ioc["start_char"], ioc["end_char"]
        if 0 <= s < e <= text_len:
            tip = f"Verified {ioc['ioc_type'].upper()}: {ioc['value']} (conf={ioc.get('confidence', 1.0):.2f})"
            events.append((s, e, 1, "hl-ioc", tip))

    for ioc in excluded_iocs:
        s, e = ioc["start_char"], ioc["end_char"]
        if 0 <= s < e <= text_len:
            tip = f"Excluded benign ({ioc.get('warninglist_name', 'warninglist')}): {ioc.get('reason', '')}"
            events.append((s, e, 2, "hl-benign", tip))

    # Map TTP spans as lowest-priority sentence background so inner IoCs remain highlighted
    ttp_spans: List[Tuple[int, int, str]] = []
    for ttp in verified_ttps:
        d = ttp.to_dict() if hasattr(ttp, "to_dict") else ttp
        s, e = d["start_char"], d["end_char"]
        if 0 <= s < e <= text_len:
            tip = f"{d['attack_id']} {d['name']} (conf={d['confidence']:.2f}) — {d['justification']}"
            ttp_spans.append((s, e, tip))

    # Sort token-level highlights and drop overlaps with higher-priority spans
    events.sort(key=lambda x: (x[0], x[2], -(x[1] - x[0])))
    accepted_tokens: List[Tuple[int, int, str, str]] = []
    last_end = 0
    for s, e, _prio, cls, tip in events:
        if s >= last_end:
            accepted_tokens.append((s, e, cls, tip))
            last_end = e

    # Merge overlapping TTP sentence highlights for clean container markup
    ttp_spans.sort(key=lambda x: (x[0], -x[1]))
    merged_ttp: List[Tuple[int, int, str]] = []
    for s, e, tip in ttp_spans:
        if not merged_ttp or s >= merged_ttp[-1][1]:
            merged_ttp.append((s, e, tip))
        else:
            prev_s, prev_e, prev_tip = merged_ttp[-1]
            merged_ttp[-1] = (prev_s, max(prev_e, e), f"{prev_tip} | {tip}")

    # Render text segments cleanly using boundary points
    points = {0, text_len}
    for s, e, _cls, _tip in accepted_tokens:
        points.add(s)
        points.add(e)
    for s, e, _tip in merged_ttp:
        points.add(s)
        points.add(e)
    sorted_pts = sorted(points)

    # Index lookup helpers
    tok_idx = 0
    ttp_idx = 0
    chunks: List[str] = []

    for i in range(len(sorted_pts) - 1):
        a, b = sorted_pts[i], sorted_pts[i + 1]
        if a >= b:
            continue
        raw_seg = raw_text[a:b]
        esc_seg = html.escape(raw_seg)

        while tok_idx < len(accepted_tokens) and accepted_tokens[tok_idx][1] <= a:
            tok_idx += 1
        while ttp_idx < len(merged_ttp) and merged_ttp[ttp_idx][1] <= a:
            ttp_idx += 1

        active_tok = (
            accepted_tokens[tok_idx]
            if tok_idx < len(accepted_tokens) and accepted_tokens[tok_idx][0] <= a and accepted_tokens[tok_idx][1] >= b
            else None
        )
        active_ttp = (
            merged_ttp[ttp_idx]
            if ttp_idx < len(merged_ttp) and merged_ttp[ttp_idx][0] <= a and merged_ttp[ttp_idx][1] >= b
            else None
        )

        if active_tok is not None:
            _s, _e, cls, tip = active_tok
            chunks.append(f'<mark class="{cls}" title="{html.escape(tip, quote=True)}">{esc_seg}</mark>')
        elif active_ttp is not None:
            _s, _e, tip = active_ttp
            chunks.append(f'<mark class="hl-ttp" title="{html.escape(tip, quote=True)}">{esc_seg}</mark>')
        else:
            chunks.append(esc_seg)

    return "".join(chunks)


def render_html_report(
    doc: AdvisoryDocument,
    verified_iocs: List[Dict[str, Any]],
    excluded_iocs: List[Dict[str, Any]],
    verified_ttps: List[MappedTTP | Dict[str, Any]],
    flagged_ttps: List[MappedTTP | Dict[str, Any]],
    schema_error_count: int,
    runtime_seconds: float,
    verifier_mode: str = "tfidf",
    output_path: str | Path | None = None,
) -> Tuple[str, float, List[str]]:
    """Verify 100% grounding and render self-contained Jinja2 HTML analyst report."""
    grounding_rate, grounding_errors = verify_grounding(doc.raw_text, verified_iocs, verified_ttps)
    ttp_dicts = [t.to_dict() if hasattr(t, "to_dict") else t for t in verified_ttps]
    flagged_dicts = [t.to_dict() if hasattr(t, "to_dict") else t for t in flagged_ttps]

    highlighted_html = build_highlighted_html(
        doc.raw_text,
        verified_iocs=verified_iocs,
        excluded_iocs=excluded_iocs,
        verified_ttps=ttp_dicts,
    )

    env = Environment(
        loader=FileSystemLoader(str(TEMPLATES_DIR)),
        autoescape=select_autoescape(["html", "xml", "j2"]),
    )
    template = env.get_template("report.html.j2")
    rendered = template.render(
        doc_id=doc.doc_id,
        source_path=doc.source_path,
        verifier_mode=verifier_mode,
        generated_at=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        verified_iocs=verified_iocs,
        excluded_iocs=excluded_iocs,
        verified_ttps=ttp_dicts,
        flagged_ttps=flagged_dicts,
        schema_error_count=schema_error_count,
        evidence_grounding_rate=grounding_rate,
        runtime_seconds=runtime_seconds,
        highlighted_html=highlighted_html,
    )

    if output_path is not None:
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(rendered, encoding="utf-8")

    return rendered, grounding_rate, grounding_errors
