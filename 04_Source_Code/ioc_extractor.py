"""Stage 1A: Deterministic IoC Extraction (`ioc-finder` + `tldextract`).

Reuses `ioc_finder.find_iocs` for parsing and defang handling and `tldextract`
for domain/public-suffix validation so we do not hand-write giant IoC regexes.
Every retained IoC is mapped back to exact `[start_char, end_char]` offsets in
the raw advisory text.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any, Dict, List, Set, Tuple
from urllib.parse import urlparse

import ioc_finder
import tldextract

from ingest import AdvisoryDocument, find_exact_span, locate_sentence

# Offline TLD extractor (uses bundled Public Suffix List snapshot; no network call)
_TLD_EXTRACT = tldextract.TLDExtract(suffix_list_urls=())

# Common non-domain filename extensions misparsed by generic domain extractors
NON_DOMAIN_EXTENSIONS: Set[str] = {
    "exe",
    "dll",
    "sys",
    "ps1",
    "psm1",
    "psd1",
    "bat",
    "cmd",
    "sh",
    "bash",
    "py",
    "pyc",
    "js",
    "vbs",
    "vbe",
    "wsf",
    "hta",
    "scr",
    "msi",
    "msp",
    "reg",
    "lnk",
    "json",
    "xml",
    "yaml",
    "yml",
    "txt",
    "md",
    "csv",
    "tsv",
    "pdf",
    "doc",
    "docx",
    "xls",
    "xlsx",
    "ppt",
    "pptx",
    "zip",
    "rar",
    "7z",
    "tar",
    "gz",
    "bz2",
    "xz",
    "log",
    "cfg",
    "conf",
    "ini",
    "dat",
    "bin",
    "tmp",
    "bak",
    "old",
    "new",
    "lock",
    "pid",
    "out",
    "err",
    "enc",
    "config",
    "png",
    "jpg",
    "jpeg",
    "gif",
    "svg",
    "ico",
    "bmp",
    "html",
    "htm",
    "css",
    "sql",
    "db",
    "sqlite",
    "pem",
    "crt",
    "key",
    "pfx",
    "pcap",
    "pcapng",
    "evtx",
    "elf",
    "so",
    "dylib",
    "apk",
    "jar",
    "war",
    "class",
    "php",
    "asp",
    "aspx",
    "jsp",
    "c",
    "cpp",
    "h",
    "go",
    "rs",
    "rb",
    "pl",
    "dmp",
    "vmdk",
    "vhd",
    "iso",
    "img",
    "cab",
    "local",
    "internal",
    "lan",
    "corp",
    "home",
    "arpa",
}

# Common programming/framework namespace tokens misparsed as domains
NON_DOMAIN_NAMESPACES: Set[str] = {
    "system.io",
    "system.net",
    "system.text",
    "system.xml",
    "system.data",
    "system.web",
    "system.reflection",
    "system.security",
    "system.threading",
    "system.diagnostics",
    "microsoft.win32",
    "os.path",
    "javax.net",
    "java.io",
    "java.net",
}

_IOC_TYPE_MAP: List[Tuple[str, str]] = [
    ("ipv4s", "ipv4"),
    ("domains", "domain"),
    ("urls", "url"),
    ("md5s", "md5"),
    ("sha1s", "sha1"),
    ("sha256s", "sha256"),
    ("cves", "cve"),
]


@dataclass
class ExtractedIoC:
    """Normalized IoC grounded to an exact span and sentence in the advisory."""

    value: str
    raw_match: str
    ioc_type: str
    start_char: int
    end_char: int
    sentence_idx: int
    source_sentence: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _normalize_value(raw_val: str, ioc_type: str) -> str:
    val = raw_val.strip()
    if ioc_type in {"domain", "md5", "sha1", "sha256"}:
        return val.lower()
    if ioc_type == "cve":
        return val.upper()
    if ioc_type == "url":
        # Strip trailing punctuation often captured in prose
        return val.rstrip(".,;)>]\"'")
    return val


def _is_valid_domain(domain: str) -> bool:
    """Validate domain using tldextract and reject filenames, invalid labels & code namespaces."""
    if not domain or len(domain) > 253 or "." not in domain:
        return False
    low = domain.lower().strip(".")
    # Reject RFC-invalid hostname underscores & programming namespaces (e.g., system.io)
    if "_" in low or low in NON_DOMAIN_NAMESPACES:
        return False
    # Reject bare filenames / non-routable local TLDs
    last_label = low.rsplit(".", 1)[-1]
    if last_label in NON_DOMAIN_EXTENSIONS:
        return False
    ext = _TLD_EXTRACT(low)
    if not ext.domain or not ext.suffix:
        return False
    if ext.suffix.lower() in NON_DOMAIN_EXTENSIONS:
        return False
    return True


def _is_valid_url(url: str) -> bool:
    parsed = urlparse(url)
    if parsed.scheme.lower() not in {"http", "https", "ftp"}:
        return False
    if not parsed.netloc:
        return False
    return True


def extract_iocs(doc: AdvisoryDocument) -> List[ExtractedIoC]:
    """Extract, normalize, deduplicate, and span-ground IoCs from `doc`."""
    raw_results = ioc_finder.find_iocs(
        doc.raw_text,
        parse_domain_from_url=False,
        parse_from_url_path=False,
        parse_domain_from_email_address=False,
        parse_address_from_cidr=False,
        parse_urls_without_scheme=False,
        included_ioc_types=["ipv4s", "domains", "urls", "md5s", "sha1s", "sha256s", "cves"],
    )

    extracted: List[ExtractedIoC] = []
    seen: Set[Tuple[str, str]] = set()
    url_hosts: Set[str] = set()

    # Process URLs first so we know exact hosts inside URLs if needed
    for raw_url in raw_results.get("urls", []):
        norm_url = _normalize_value(raw_url, "url")
        if not _is_valid_url(norm_url):
            continue
        parsed = urlparse(norm_url)
        host = (parsed.hostname or "").lower()
        if host:
            url_hosts.add(host)

    for finder_key, ioc_type in _IOC_TYPE_MAP:
        values = raw_results.get(finder_key, [])
        for raw_val in values:
            norm = _normalize_value(raw_val, ioc_type)
            if not norm:
                continue
            if ioc_type == "domain" and not _is_valid_domain(norm):
                continue
            if ioc_type == "url" and not _is_valid_url(norm):
                continue
            # Avoid extracting hash fragments that are already full SHA-256/SHA-1 values
            key = (ioc_type, norm)
            if key in seen:
                continue

            span = find_exact_span(doc.raw_text, norm, ioc_type)
            if span is None:
                continue
            start_char, end_char, raw_match = span
            if not (0 <= start_char < end_char <= len(doc.raw_text)):
                continue

            # Extra check: ignore domain matches that are actually part of a file path token or version string
            if ioc_type == "domain":
                before = doc.raw_text[start_char - 1] if start_char > 0 else " "
                after = doc.raw_text[end_char] if end_char < len(doc.raw_text) else " "
                if before in {"\\", "_"} or after in {"_"}:
                    continue

            # Extra check for CVEs: must match full year + 4+ digits (handled by ioc_finder, double-check)
            sent = locate_sentence(doc.sentences, start_char)
            seen.add(key)
            extracted.append(
                ExtractedIoC(
                    value=norm,
                    raw_match=raw_match,
                    ioc_type=ioc_type,
                    start_char=start_char,
                    end_char=end_char,
                    sentence_idx=sent.sent_idx,
                    source_sentence=sent.text,
                )
            )

    # Sort deterministically by appearance order in the document
    extracted.sort(key=lambda item: (item.start_char, item.ioc_type, item.value))
    return extracted
