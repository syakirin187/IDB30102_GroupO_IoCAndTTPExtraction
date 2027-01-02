"""Multi-format advisory ingestion, sentence splitting, and char-offset indexing.

Supports:
- Local `.txt`, `.md`, `.html`/`.htm` files
- Multi-page `.pdf` threat reports (via `pypdf`)
- Live HTTP/HTTPS advisory URLs (via `requests` + `beautifulsoup4`, with
  automatic `curl.exe`/`curl` fallback on HTTP 403)
- Raw pasted text (`load_raw_text`)

Preserves exact `[start_char, end_char]` spans inside the source document while
supporting defanged indicator lookup.
"""

from __future__ import annotations

import io
import logging
import re
import shutil
import subprocess
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

import requests
from bs4 import BeautifulSoup, Tag
from pypdf import PdfReader

logger = logging.getLogger(__name__)

_BROWSER_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
)


@dataclass(frozen=True)
class SentenceSpan:
    """A sentence slice grounded to exact offsets in `raw_text`."""

    sent_idx: int
    start_char: int
    end_char: int
    text: str
    section_role: str = "threat_narrative"

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class AdvisoryDocument:
    """Loaded CTI advisory with exact raw text and indexed sentences."""

    doc_id: str
    source_path: str
    raw_text: str
    sentences: List[SentenceSpan]


# Abbreviations that should not trigger sentence splits
_ABBREVIATIONS = {
    "e.g",
    "i.e",
    "etc",
    "vs",
    "u.s",
    "no",
    "fig",
    "dr",
    "mr",
    "ms",
    "inc",
    "ltd",
    "corp",
    "v",
    "al",
}


def _strip_html(html: str) -> str:
    """Extract clean narrative text from HTML, preserving table cell boundaries."""
    soup = BeautifulSoup(html, "html.parser")
    main = soup.find("main", id="main") or soup.find("main") or soup.find("article") or soup.body or soup
    for tag in main.find_all(["script", "style", "noscript", "nav", "header", "footer", "form", "svg"]):
        tag.decompose()
    for selector in [".c-breadcrumbs", ".c-sidebar", ".l-sidebar", ".usa-breadcrumb", ".c-share"]:
        for tag in main.select(selector):
            tag.decompose()

    lines: List[str] = []
    block_tags = {"h1", "h2", "h3", "h4", "h5", "h6", "p", "li", "tr", "pre", "blockquote"}

    def _clean(text: str) -> str:
        return re.sub(r"[ \t\r\f\v]+", " ", text).strip()

    for elem in main.descendants:
        if not isinstance(elem, Tag):
            continue
        name = elem.name.lower()
        if name not in block_tags:
            continue
        if name in {"p", "li"} and elem.find_parent("tr") is not None:
            continue
        if name == "tr":
            cells = [_clean(cell.get_text(" ", strip=True)) for cell in elem.find_all(["th", "td"])]
            cells = [c for c in cells if c]
            if cells:
                lines.append(" | ".join(cells))
            continue
        text = _clean(elem.get_text(" ", strip=True))
        if not text:
            continue
        lines.append(f"- {text}" if name == "li" else text)

    if not lines:
        return main.get_text("\n", strip=True)

    deduped: List[str] = []
    for line in lines:
        if not deduped or deduped[-1] != line:
            deduped.append(line)
    return "\n".join(deduped) + "\n"


def _fetch_url_bytes(url: str, timeout: int = 45) -> Tuple[bytes, str]:
    """Download URL bytes + content-type via requests, falling back to curl on HTTP 403."""
    session = requests.Session()
    session.headers.update(
        {
            "User-Agent": _BROWSER_UA,
            "Accept": "text/html,application/pdf,application/xhtml+xml,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.9",
        }
    )
    try:
        resp = session.get(url, timeout=timeout)
        if resp.status_code == 200:
            return resp.content, resp.headers.get("Content-Type", "")
        if resp.status_code != 403:
            resp.raise_for_status()
    except requests.RequestException as exc:
        logger.debug("requests fetch failed for %s (%s); falling back to curl.", url, exc)

    curl_bin = shutil.which("curl.exe") or shutil.which("curl")
    if not curl_bin:
        raise RuntimeError(f"Failed to fetch URL {url}: HTTP blocked and curl unavailable.")
    proc = subprocess.run(
        [curl_bin, "-fsSL", "--max-time", str(timeout), "-A", _BROWSER_UA, url],
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"curl failed for {url} (rc={proc.returncode}): {err}")
    ctype = "application/pdf" if url.lower().endswith(".pdf") or proc.stdout[:4] == b"%PDF" else "text/html"
    return proc.stdout, ctype


def _safe_doc_id_from_url(url: str) -> str:
    parsed = urlparse(url)
    tail = Path(parsed.path.rstrip("/")).stem or parsed.netloc
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", tail).strip("_")
    return cleaned[:64] or "url_advisory"


# --- Section-Aware Threat-Behaviour Classifier (v4.1) ---
_DEFENSIVE_SECTION_RE = re.compile(
    r"^\s*(?:#+\s*)?(?:\d+(?:\.\d+)*\.?\s+)?"
    r"(?:recommended\s+)?(?:"
    r"mitigations?|validate\s+security\s+controls|security\s+controls|"
    r"additional\s+resources|resources|reporting(?:\s+and\s+notification)?|"
    r"contact\s+information|contact(?:\s+us)?|disclaimer|"
    r"version\s+history|document\s+history|revision\s+history|"
    r"acknowledg(?:e)?ments?|related\s+advisories|"
    r"notes?(?:\s*/\s*references)?|references|further\s+reading|"
    r"table\s+of\s+contents|appendix(?:\s+[A-Z0-9]+)?|feedback|see\s+also|"
    r"applying\s+mitigations|hardening|detection\s+and\s+mitigation|"
    r"incident\s+response(?:\s+recommendations)?|response\s+recommendations|recommended\s+actions"
    r")(?:\s*[:\-–—].{0,40})?\s*$",
    flags=re.IGNORECASE,
)

_THREAT_SECTION_RE = re.compile(
    r"^\s*(?:#+\s*)?(?:\d+(?:\.\d+)*\.?\s+)?"
    r"(?:"
    r"executive\s+summary|summary|background|overview|technical\s+details|"
    r"threat\s+actor\s+(?:activity|overview|profile|infrastructure)|"
    r"tactics,?\s+techniques,?\s+and\s+procedures|"
    r"mitre\s+att&ck\s+tactics\s+and\s+techniques|att&ck\s+tactics\s+and\s+techniques|"
    r"malware\s+analysis|initial\s+access|execution|persistence|"
    r"privilege\s+escalation|defense\s+evasion|credential\s+access|"
    r"discovery|lateral\s+movement|collection|command\s+and\s+control|"
    r"exfiltration|impact|exploitation|attack\s+(?:chain|lifecycle|flow)|"
    r"campaign(?:\s+overview)?|indicators?\s+of\s+compromise|key\s+findings|"
    r"ransomware\s+activity|observed\s+activity|victimology"
    r")(?:\s*[:\-–—].{0,40})?\s*$",
    flags=re.IGNORECASE,
)


def classify_section_roles(spans: List[SentenceSpan]) -> List[SentenceSpan]:
    """Tag each sentence span as `threat_narrative` or `defensive_boilerplate`.

    Domain-general heading detector:
    - Switches role on short standalone section headers (`len <= 95`, not a
      pipe-delimited IoC table row, not a multi-clause prose sentence).
    - If no section headers match anywhere in the document (e.g., raw pasted
      prose), every sentence remains `threat_narrative`.
    - Does NOT restrict IoC extraction; Stage 2 TTP inference uses this tag so
      mitigation/reporting/reference prose does not trigger false-positive TTPs.
    """
    if not spans:
        return spans

    matched_any_header = False
    roles: List[str] = []
    current_role = "threat_narrative"

    for span in spans:
        txt = span.text.strip()
        is_header_shape = (
            3 <= len(txt) <= 95
            and " | " not in txt
            and not txt.startswith("- ")
            and not re.search(r"[.!?]\s+[A-Z]", txt)
            and not (txt.endswith(".") and len(txt.split()) > 6)
        )
        if is_header_shape:
            # Remove trailing colon for matching
            probe = txt.rstrip(":").strip()
            if _DEFENSIVE_SECTION_RE.match(probe):
                current_role = "defensive_boilerplate"
                matched_any_header = True
                roles.append("defensive_boilerplate")
                continue
            if _THREAT_SECTION_RE.match(probe):
                current_role = "threat_narrative"
                matched_any_header = True
                roles.append("threat_narrative")
                continue
        roles.append(current_role)

    if not matched_any_header:
        return spans

    return [
        SentenceSpan(
            sent_idx=s.sent_idx,
            start_char=s.start_char,
            end_char=s.end_char,
            text=s.text,
            section_role=r,
        )
        for s, r in zip(spans, roles)
    ]


def split_sentences(raw_text: str) -> List[SentenceSpan]:
    """Split text into sentence spans without breaking IPs, defangs, decimals, or T-IDs.

    Guarantees `raw_text[span.start_char:span.end_char] == span.text`.
    """
    spans: List[SentenceSpan] = []
    sent_idx = 0
    pos = 0
    n = len(raw_text)

    while pos < n:
        nl = raw_text.find("\n", pos)
        line_end = n if nl == -1 else nl
        line = raw_text[pos:line_end]

        if line.strip():
            seg_start = 0
            for m in re.finditer(r"([.!?]+)(\s+)(?=[\"'(A-Z\[])", line):
                punct_pos = m.start()
                punct_char = m.group(1)[0]
                if punct_char == ".":
                    prefix = line[max(0, punct_pos - 12) : punct_pos]
                    word_match = re.search(r"([A-Za-z0-9._\[\]]+)$", prefix)
                    if word_match:
                        token = word_match.group(1).lower()
                        if token in _ABBREVIATIONS or (len(token) == 1 and token.isalpha()):
                            continue
                        if re.fullmatch(r"\d+", token):
                            continue
                seg_end = m.end(1)
                abs_start = pos + seg_start
                abs_end = pos + seg_end
                while abs_start < abs_end and raw_text[abs_start].isspace():
                    abs_start += 1
                while abs_end > abs_start and raw_text[abs_end - 1].isspace():
                    abs_end -= 1
                if abs_end > abs_start:
                    spans.append(
                        SentenceSpan(
                            sent_idx=sent_idx,
                            start_char=abs_start,
                            end_char=abs_end,
                            text=raw_text[abs_start:abs_end],
                        )
                    )
                    sent_idx += 1
                seg_start = m.end()

            abs_start = pos + seg_start
            abs_end = line_end
            while abs_start < abs_end and raw_text[abs_start].isspace():
                abs_start += 1
            while abs_end > abs_start and raw_text[abs_end - 1].isspace():
                abs_end -= 1
            if abs_end > abs_start:
                spans.append(
                    SentenceSpan(
                        sent_idx=sent_idx,
                        start_char=abs_start,
                        end_char=abs_end,
                        text=raw_text[abs_start:abs_end],
                    )
                )
                sent_idx += 1

        if nl == -1:
            break
        pos = nl + 1

    return classify_section_roles(spans)


def load_raw_text(
    raw_text: str,
    doc_id: str = "pasted_advisory",
    source_path: str = "<raw_text>",
) -> AdvisoryDocument:
    """Build an `AdvisoryDocument` directly from raw pasted or decoded text."""
    text = raw_text.replace("\r\n", "\n").replace("\r", "\n")
    sentences = split_sentences(text)
    return AdvisoryDocument(
        doc_id=doc_id,
        source_path=source_path,
        raw_text=text,
        sentences=sentences,
    )


def load_pdf_bytes(
    data: bytes,
    doc_id: str = "uploaded_pdf",
    source_path: str = "<uploaded.pdf>",
) -> AdvisoryDocument:
    """Extract text from PDF bytes using `pypdf` and index exact sentence offsets."""
    reader = PdfReader(io.BytesIO(data))
    pages: List[str] = []
    for page in reader.pages:
        extracted = page.extract_text() or ""
        if extracted.strip():
            pages.append(extracted.strip())
    combined = "\n\n".join(pages) + ("\n" if pages else "")
    return load_raw_text(combined, doc_id=doc_id, source_path=source_path)


def load_url(url: str, timeout: int = 45, doc_id: Optional[str] = None) -> AdvisoryDocument:
    """Fetch a live HTTP/HTTPS advisory (HTML or PDF) and return an `AdvisoryDocument`."""
    raw_bytes, ctype = _fetch_url_bytes(url, timeout=timeout)
    resolved_id = doc_id or _safe_doc_id_from_url(url)
    if "pdf" in ctype.lower() or raw_bytes[:4] == b"%PDF" or url.lower().endswith(".pdf"):
        return load_pdf_bytes(raw_bytes, doc_id=resolved_id, source_path=url)
    html = raw_bytes.decode("utf-8", errors="replace")
    text = _strip_html(html)
    return load_raw_text(text, doc_id=resolved_id, source_path=url)


def load_advisory(source: str | Path, doc_id: Optional[str] = None) -> AdvisoryDocument:
    """Auto-route `.txt`, `.md`, `.html`, `.pdf`, or live HTTP/HTTPS URL into `AdvisoryDocument`."""
    src_str = str(source).strip()
    if src_str.lower().startswith(("http://", "https://")):
        return load_url(src_str, doc_id=doc_id)

    file_path = Path(src_str)
    resolved_id = doc_id or file_path.stem
    suffix = file_path.suffix.lower()

    if suffix == ".pdf":
        return load_pdf_bytes(file_path.read_bytes(), doc_id=resolved_id, source_path=str(file_path))

    raw = file_path.read_text(encoding="utf-8", errors="replace")
    if suffix in {".html", ".htm"}:
        raw = _strip_html(raw)
    return load_raw_text(raw, doc_id=resolved_id, source_path=str(file_path))


# --- Blind-Mode Redaction (kills ATT&CK ID leakage critique) ---
_ATTACK_TABLE_HEADER_RE = re.compile(
    r"^\s*(?:#+\s*)?(?:MITRE\s+)?ATT&CK\s+(?:Tactics\s+and\s+Techniques|Techniques(?:\s+and\s+Tactics)?|Framework|Mapping)\s*$",
    flags=re.IGNORECASE,
)
_MAJOR_SECTION_STOP_RE = re.compile(
    r"^\s*(?:#+\s*)?(?:"
    r"Indicators\s+of\s+Compromise|IoCs|Technical\s+Details|Mitigations|"
    r"Incident\s+Response|Validate\s+Security\s+Controls|Detection|"
    r"References|Acknowledgments|Acknowledgements|Reporting|Contact|"
    r"Table\s+of\s+Contents|Disclaimer|Resources|Recommended\s+Mitigations|"
    r"Network\s+Signatures|YARA\s+Rules|Appendix"
    r")\b",
    flags=re.IGNORECASE,
)
_INLINE_ATTACK_ID_BRACKET_RE = re.compile(
    r"\s*[\[\(]\s*(?:T1\d{3}(?:\.\d{3})?|T08\d{2}(?:\.\d{3})?|TA\d{4})(?:\s*[,;/]\s*(?:T1\d{3}(?:\.\d{3})?|T08\d{2}(?:\.\d{3})?|TA\d{4}))*\s*[\]\)]",
    flags=re.IGNORECASE,
)
_INLINE_ATTACK_ID_RE = re.compile(
    r"\b(?:T1\d{3}(?:\.\d{3})?|T08\d{2}(?:\.\d{3})?|TA\d{4})\b",
    flags=re.IGNORECASE,
)


def redact_attack_markers(text: str) -> str:
    """Deterministically strip ATT&CK summary tables and inline T-IDs/TA-IDs."""
    lines = text.splitlines()
    kept_lines: List[str] = []
    in_attack_table = False

    for line in lines:
        stripped = line.strip()
        if not in_attack_table and _ATTACK_TABLE_HEADER_RE.match(stripped):
            in_attack_table = True
            continue
        if in_attack_table:
            # Exit ATT&CK summary table at next major advisory section header
            if _MAJOR_SECTION_STOP_RE.match(stripped) and not re.search(r"\bT1\d{3}\b", stripped):
                in_attack_table = False
            else:
                continue
        # Strip table-like pipe rows that explicitly enumerate tactic | technique | ID
        if " | " in line and _INLINE_ATTACK_ID_RE.search(line):
            continue
        cleaned = _INLINE_ATTACK_ID_BRACKET_RE.sub("", line)
        cleaned = _INLINE_ATTACK_ID_RE.sub("", cleaned)
        # Clean stray empty brackets / double spaces left behind
        cleaned = re.sub(r"\[\s*\]|\(\s*\)", "", cleaned)
        cleaned = re.sub(r"[ \t]{2,}", " ", cleaned).strip()
        kept_lines.append(cleaned)

    return "\n".join(kept_lines) + "\n"


def load_advisory_blind(doc: AdvisoryDocument) -> AdvisoryDocument:
    """Return a redacted copy of `doc` with zero ATT&CK IDs/tables & re-indexed offsets."""
    redacted = redact_attack_markers(doc.raw_text)
    return load_raw_text(
        redacted,
        doc_id=f"{doc.doc_id}",
        source_path=f"{doc.source_path}#blind",
    )


def _defang_token_pattern(value: str, ioc_type: str) -> re.Pattern[str]:
    """Build a targeted regex matching either fanged or defanged forms of `value`."""
    dot_pat = r"(?:\.|\[\.\]|\\\.|\(\.\)|\{\.\}|\[dot\])"
    colon_pat = r"(?::|\[:\])"
    at_pat = r"(?:@|\[@\]|\[at\])"
    slash_pat = r"(?:/|\[/\])"

    parts: List[str] = []
    text = value
    if ioc_type == "url":
        if text.lower().startswith("https://"):
            parts.append(r"h[tx]{2}ps" + colon_pat + slash_pat + slash_pat)
            text = text[8:]
        elif text.lower().startswith("http://"):
            parts.append(r"h[tx]{2}p" + colon_pat + slash_pat + slash_pat)
            text = text[7:]

    for ch in text:
        if ch == ".":
            parts.append(dot_pat)
        elif ch == ":":
            parts.append(colon_pat)
        elif ch == "@":
            parts.append(at_pat)
        elif ch == "/":
            parts.append(slash_pat)
        else:
            parts.append(re.escape(ch))

    body = "".join(parts)
    if ioc_type in {"ipv4", "md5", "sha1", "sha256", "cve"}:
        pattern = rf"(?<![A-Za-z0-9]){body}(?![A-Za-z0-9])"
    elif ioc_type == "domain":
        pattern = rf"(?<![A-Za-z0-9\-]){body}(?![A-Za-z0-9\-])"
    else:
        pattern = body

    return re.compile(pattern, flags=re.IGNORECASE)


def find_exact_span(
    raw_text: str,
    normalized_value: str,
    ioc_type: str,
    start_hint: int = 0,
) -> Optional[Tuple[int, int, str]]:
    """Locate `[start_char, end_char]` and exact `raw_match` in `raw_text`."""
    if not normalized_value:
        return None

    idx = raw_text.find(normalized_value, start_hint)
    if idx != -1:
        end = idx + len(normalized_value)
        return (idx, end, raw_text[idx:end])

    regex = _defang_token_pattern(normalized_value, ioc_type)
    match = regex.search(raw_text, start_hint)
    if match:
        return (match.start(), match.end(), match.group(0))

    if start_hint > 0:
        match = regex.search(raw_text)
        if match:
            return (match.start(), match.end(), match.group(0))

    if ioc_type == "url" and normalized_value.endswith("/"):
        trimmed = normalized_value.rstrip("/")
        return find_exact_span(raw_text, trimmed, ioc_type, 0)

    return None


def locate_sentence(sentences: List[SentenceSpan], start_char: int) -> SentenceSpan:
    """Return the `SentenceSpan` containing `start_char` (or closest fallback)."""
    for span in sentences:
        if span.start_char <= start_char < span.end_char:
            return span
    best = sentences[0]
    for span in sentences:
        if span.start_char <= start_char:
            best = span
        else:
            break
    return best
