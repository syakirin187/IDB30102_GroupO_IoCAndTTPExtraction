"""Advisory ingestion, sentence splitting, and exact character-offset indexing.

Preserves raw advisory text while supporting defanged indicator lookup back to
exact `[start_char, end_char]` spans inside the source document.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from bs4 import BeautifulSoup


@dataclass(frozen=True)
class SentenceSpan:
    """A sentence slice grounded to exact offsets in `raw_text`."""

    sent_idx: int
    start_char: int
    end_char: int
    text: str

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
    soup = BeautifulSoup(html, "html.parser")
    main = soup.find("main") or soup.find("article") or soup.body or soup
    for tag in main.find_all(["script", "style", "noscript"]):
        tag.decompose()
    return main.get_text("\n", strip=False)


def split_sentences(raw_text: str) -> List[SentenceSpan]:
    """Split text into sentence spans without breaking IPs, defangs, decimals, or T-IDs.

    Guarantees `raw_text[span.start_char:span.end_char] == span.text`.
    """
    spans: List[SentenceSpan] = []
    sent_idx = 0
    pos = 0
    n = len(raw_text)

    while pos < n:
        # Process line-by-line (preserve paragraph & table row boundaries)
        nl = raw_text.find("\n", pos)
        line_end = n if nl == -1 else nl
        line = raw_text[pos:line_end]

        if line.strip():
            # Split inside the line on sentence-ending punctuation followed by whitespace + uppercase/digit/open-paren
            seg_start = 0
            for m in re.finditer(r"([.!?]+)(\s+)(?=[\"'(A-Z\[])", line):
                punct_pos = m.start()
                punct_char = m.group(1)[0]
                if punct_char == ".":
                    # Avoid splitting on abbreviations, decimals, IPs, domains, or sub-technique IDs
                    prefix = line[max(0, punct_pos - 12) : punct_pos]
                    word_match = re.search(r"([A-Za-z0-9._\[\]]+)$", prefix)
                    if word_match:
                        token = word_match.group(1).lower()
                        if token in _ABBREVIATIONS or len(token) == 1 and token.isalpha():
                            continue
                        if re.fullmatch(r"\d+", token):
                            continue
                seg_end = m.end(1)
                abs_start = pos + seg_start
                abs_end = pos + seg_end
                # Trim outer whitespace while keeping exact offsets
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

            # Trailing segment of the line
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

    return spans


def load_advisory(path: str | Path) -> AdvisoryDocument:
    """Load `.txt`, `.md`, or `.html` advisory and index sentence spans."""
    file_path = Path(path)
    raw = file_path.read_text(encoding="utf-8", errors="replace")
    if file_path.suffix.lower() in {".html", ".htm"}:
        raw = _strip_html(raw)
    sentences = split_sentences(raw)
    return AdvisoryDocument(
        doc_id=file_path.stem,
        source_path=str(file_path),
        raw_text=raw,
        sentences=sentences,
    )


def _defang_token_pattern(value: str, ioc_type: str) -> re.Pattern[str]:
    """Build a targeted regex matching either fanged or defanged forms of `value`."""
    dot_pat = r"(?:\.|\[\.\]|\\\.|\(\.\)|\{\.\}|\[dot\])"
    colon_pat = r"(?::|\[:\])"
    at_pat = r"(?:@|\[@\]|\[at\])"
    slash_pat = r"(?:/|\[/\])"

    # Special scheme handling for URLs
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
        # Prevent matching substrings inside longer identifiers/IPs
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

    # Fast exact/case-insensitive search first
    idx = raw_text.find(normalized_value, start_hint)
    if idx != -1:
        end = idx + len(normalized_value)
        return (idx, end, raw_text[idx:end])

    # Defang-aware regex match
    regex = _defang_token_pattern(normalized_value, ioc_type)
    match = regex.search(raw_text, start_hint)
    if match:
        return (match.start(), match.end(), match.group(0))

    # Retry from start if hint skipped an earlier match
    if start_hint > 0:
        match = regex.search(raw_text)
        if match:
            return (match.start(), match.end(), match.group(0))

    # For URLs, strip trailing slash if parser added one
    if ioc_type == "url" and normalized_value.endswith("/"):
        trimmed = normalized_value.rstrip("/")
        return find_exact_span(raw_text, trimmed, ioc_type, 0)

    return None


def locate_sentence(sentences: List[SentenceSpan], start_char: int) -> SentenceSpan:
    """Return the `SentenceSpan` containing `start_char` (or closest fallback)."""
    for span in sentences:
        if span.start_char <= start_char < span.end_char:
            return span
    # Fallback to nearest preceding sentence
    best = sentences[0]
    for span in sentences:
        if span.start_char <= start_char:
            best = span
        else:
            break
    return best
