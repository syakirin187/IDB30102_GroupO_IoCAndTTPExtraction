"""CTI-Verify v4.6 — SQLite Workspace, Analyst Triage Overrides & Org Allowlist.

Pure stdlib `sqlite3` persistence layer (zero extra dependencies, 100% offline).
Default DB path: `06_Results_or_Expected_Output/workspace.db` (overridable via
environment variable `CTI_VERIFY_WORKSPACE_DB` for isolated test runs).
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional
from urllib.parse import urlparse

_THIS_DIR = Path(__file__).resolve().parent
_REPO_ROOT = _THIS_DIR.parent
_DEFAULT_DB_PATH = _REPO_ROOT / "06_Results_or_Expected_Output" / "workspace.db"

VALID_TRIAGE_STATUSES = {"approved", "suppressed", "default"}
VALID_ALLOWLIST_KINDS = {"domain", "ip", "cidr", "url", "hash", "keyword"}


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def get_workspace_db_path() -> Path:
    env_path = os.environ.get("CTI_VERIFY_WORKSPACE_DB", "").strip()
    target = Path(env_path) if env_path else _DEFAULT_DB_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    return target


@contextmanager
def _connect(db_path: Optional[Path] = None) -> Iterator[sqlite3.Connection]:
    path = Path(db_path) if db_path is not None else get_workspace_db_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), timeout=10.0)
    conn.row_factory = sqlite3.Row
    try:
        init_db_conn(conn)
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db_conn(conn: sqlite3.Connection) -> None:
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS cases (
            case_id TEXT PRIMARY KEY,
            doc_id TEXT NOT NULL,
            title TEXT NOT NULL,
            source_type TEXT NOT NULL,
            tags_json TEXT NOT NULL DEFAULT '[]',
            notes TEXT NOT NULL DEFAULT '',
            raw_text TEXT NOT NULL,
            result_json TEXT NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS triage_overrides (
            doc_id TEXT NOT NULL,
            entity_type TEXT NOT NULL,
            entity_key TEXT NOT NULL,
            status TEXT NOT NULL,
            note TEXT NOT NULL DEFAULT '',
            updated_at TEXT NOT NULL,
            PRIMARY KEY (doc_id, entity_type, entity_key)
        );

        CREATE TABLE IF NOT EXISTS org_allowlist (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            value TEXT NOT NULL,
            kind TEXT NOT NULL,
            reason TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL,
            UNIQUE(value, kind)
        );

        CREATE TABLE IF NOT EXISTS plugin_state (
            plugin_id TEXT PRIMARY KEY,
            enabled INTEGER NOT NULL,
            config_json TEXT NOT NULL DEFAULT '{}'
        );
        """
    )


def init_db(db_path: Optional[Path] = None) -> Path:
    path = Path(db_path) if db_path is not None else get_workspace_db_path()
    with _connect(path):
        pass
    return path


# ---------------------------------------------------------------------------
# Workspace Cases CRUD
# ---------------------------------------------------------------------------

def _safe_case_id(doc_id: str) -> str:
    slug = re.sub(r"[^A-Za-z0-9_.-]+", "_", (doc_id or "case").strip()).strip("._") or "case"
    return f"{slug[:40]}-{uuid.uuid4().hex[:8]}"


def _row_to_case_summary(row: sqlite3.Row) -> Dict[str, Any]:
    tags: List[str] = []
    try:
        parsed_tags = json.loads(row["tags_json"])
        if isinstance(parsed_tags, list):
            tags = [str(t) for t in parsed_tags if str(t).strip()]
    except Exception:
        tags = []
    counts: Dict[str, Any] = {}
    try:
        res = json.loads(row["result_json"])
        if isinstance(res, dict):
            counts = dict(res.get("kpis") or {})
    except Exception:
        counts = {}
    return {
        "case_id": row["case_id"],
        "doc_id": row["doc_id"],
        "title": row["title"],
        "source_type": row["source_type"],
        "tags": tags,
        "notes": row["notes"],
        "kpis": counts,
        "size_bytes": len((row["raw_text"] or "").encode("utf-8")),
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


def save_case(
    doc_id: str,
    raw_text: str,
    result_payload: Dict[str, Any],
    title: Optional[str] = None,
    source_type: str = "paste",
    tags: Optional[List[str]] = None,
    notes: str = "",
    case_id: Optional[str] = None,
    db_path: Optional[Path] = None,
) -> Dict[str, Any]:
    now = _utc_now()
    clean_doc_id = (doc_id or "custom_case").strip() or "custom_case"
    clean_title = (title or clean_doc_id).strip() or clean_doc_id
    clean_tags = [str(t).strip() for t in (tags or []) if str(t).strip()]
    cid = (case_id or "").strip() or _safe_case_id(clean_doc_id)
    result_json = json.dumps(result_payload, ensure_ascii=False)
    tags_json = json.dumps(clean_tags, ensure_ascii=False)

    with _connect(db_path) as conn:
        existing = conn.execute("SELECT created_at FROM cases WHERE case_id = ?", (cid,)).fetchone()
        created_at = existing["created_at"] if existing else now
        conn.execute(
            """
            INSERT INTO cases (case_id, doc_id, title, source_type, tags_json, notes, raw_text, result_json, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(case_id) DO UPDATE SET
                doc_id = excluded.doc_id,
                title = excluded.title,
                source_type = excluded.source_type,
                tags_json = excluded.tags_json,
                notes = excluded.notes,
                raw_text = excluded.raw_text,
                result_json = excluded.result_json,
                updated_at = excluded.updated_at
            """,
            (cid, clean_doc_id, clean_title, source_type or "paste", tags_json, notes or "", raw_text or "", result_json, created_at, now),
        )
        row = conn.execute("SELECT * FROM cases WHERE case_id = ?", (cid,)).fetchone()
    return _row_to_case_summary(row)


def list_cases(db_path: Optional[Path] = None) -> List[Dict[str, Any]]:
    with _connect(db_path) as conn:
        rows = conn.execute("SELECT * FROM cases ORDER BY updated_at DESC, created_at DESC").fetchall()
    return [_row_to_case_summary(r) for r in rows]


def get_case(case_id: str, db_path: Optional[Path] = None) -> Optional[Dict[str, Any]]:
    with _connect(db_path) as conn:
        row = conn.execute("SELECT * FROM cases WHERE case_id = ?", (case_id,)).fetchone()
    if not row:
        return None
    summary = _row_to_case_summary(row)
    summary["raw_text"] = row["raw_text"]
    try:
        summary["result"] = json.loads(row["result_json"])
    except Exception:
        summary["result"] = {}
    return summary


def list_cases_full(db_path: Optional[Path] = None) -> List[Dict[str, Any]]:
    """Return full saved cases (including parsed result payloads) for live correlation."""
    with _connect(db_path) as conn:
        rows = conn.execute("SELECT * FROM cases ORDER BY updated_at DESC").fetchall()
    out: List[Dict[str, Any]] = []
    for row in rows:
        item = _row_to_case_summary(row)
        try:
            item["result"] = json.loads(row["result_json"])
        except Exception:
            item["result"] = {}
        out.append(item)
    return out


def delete_case(case_id: str, db_path: Optional[Path] = None) -> bool:
    with _connect(db_path) as conn:
        cur = conn.execute("DELETE FROM cases WHERE case_id = ?", (case_id,))
        return cur.rowcount > 0


# ---------------------------------------------------------------------------
# Analyst Triage Overrides
# ---------------------------------------------------------------------------

def set_triage_override(
    doc_id: str,
    entity_type: str,
    entity_key: str,
    status: str,
    note: str = "",
    db_path: Optional[Path] = None,
) -> Dict[str, Any]:
    clean_status = (status or "default").strip().lower()
    if clean_status not in VALID_TRIAGE_STATUSES:
        raise ValueError(f"status must be one of {sorted(VALID_TRIAGE_STATUSES)}")
    clean_doc = (doc_id or "").strip()
    clean_type = (entity_type or "").strip().lower()
    clean_key = (entity_key or "").strip()
    clean_note = (note or "").strip()
    if not clean_doc or not clean_type or not clean_key:
        raise ValueError("doc_id, entity_type, and entity_key are required.")
    now = _utc_now()
    with _connect(db_path) as conn:
        if clean_status == "default" and not clean_note:
            conn.execute(
                "DELETE FROM triage_overrides WHERE doc_id = ? AND entity_type = ? AND entity_key = ?",
                (clean_doc, clean_type, clean_key),
            )
        else:
            conn.execute(
                """
                INSERT INTO triage_overrides (doc_id, entity_type, entity_key, status, note, updated_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(doc_id, entity_type, entity_key) DO UPDATE SET
                    status = excluded.status,
                    note = excluded.note,
                    updated_at = excluded.updated_at
                """,
                (clean_doc, clean_type, clean_key, clean_status, clean_note, now),
            )
    return {
        "doc_id": clean_doc,
        "entity_type": clean_type,
        "entity_key": clean_key,
        "status": clean_status,
        "note": clean_note,
        "updated_at": now,
    }


def get_triage_overrides(doc_id: str, db_path: Optional[Path] = None) -> List[Dict[str, Any]]:
    with _connect(db_path) as conn:
        rows = conn.execute(
            "SELECT doc_id, entity_type, entity_key, status, note, updated_at FROM triage_overrides WHERE doc_id = ? ORDER BY updated_at DESC",
            (doc_id,),
        ).fetchall()
    return [dict(r) for r in rows]


# ---------------------------------------------------------------------------
# Organization Allowlist
# ---------------------------------------------------------------------------

def _normalize_allowlist_entry(value: str, kind: str) -> tuple[str, str]:
    clean_kind = (kind or "domain").strip().lower()
    if clean_kind not in VALID_ALLOWLIST_KINDS:
        raise ValueError(f"kind must be one of {sorted(VALID_ALLOWLIST_KINDS)}")
    clean_val = (value or "").strip()
    if not clean_val:
        raise ValueError("Allowlist value cannot be empty.")
    if clean_kind == "cidr":
        net = ipaddress.ip_network(clean_val, strict=False)
        clean_val = str(net)
    elif clean_kind == "ip":
        addr = ipaddress.ip_address(clean_val)
        clean_val = str(addr)
    else:
        clean_val = clean_val.lower()
    return clean_val, clean_kind


def list_allowlist(db_path: Optional[Path] = None) -> List[Dict[str, Any]]:
    with _connect(db_path) as conn:
        rows = conn.execute(
            "SELECT id, value, kind, reason, created_at FROM org_allowlist ORDER BY id DESC"
        ).fetchall()
    return [dict(r) for r in rows]


def add_allowlist_entry(
    value: str,
    kind: str = "domain",
    reason: str = "",
    db_path: Optional[Path] = None,
) -> Dict[str, Any]:
    clean_val, clean_kind = _normalize_allowlist_entry(value, kind)
    clean_reason = (reason or "").strip()
    now = _utc_now()
    with _connect(db_path) as conn:
        conn.execute(
            """
            INSERT INTO org_allowlist (value, kind, reason, created_at)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(value, kind) DO UPDATE SET reason = excluded.reason
            """,
            (clean_val, clean_kind, clean_reason, now),
        )
        row = conn.execute(
            "SELECT id, value, kind, reason, created_at FROM org_allowlist WHERE value = ? AND kind = ?",
            (clean_val, clean_kind),
        ).fetchone()
    return dict(row)


def delete_allowlist_entry(entry_id: int, db_path: Optional[Path] = None) -> bool:
    with _connect(db_path) as conn:
        cur = conn.execute("DELETE FROM org_allowlist WHERE id = ?", (int(entry_id),))
        return cur.rowcount > 0


def import_allowlist(entries: List[Dict[str, Any]], db_path: Optional[Path] = None) -> Dict[str, Any]:
    added = 0
    errors: List[str] = []
    for idx, entry in enumerate(entries or []):
        if not isinstance(entry, dict):
            errors.append(f"Row {idx}: expected object.")
            continue
        try:
            add_allowlist_entry(
                value=str(entry.get("value", "")),
                kind=str(entry.get("kind", "domain")),
                reason=str(entry.get("reason", "Imported org allowlist entry")),
                db_path=db_path,
            )
            added += 1
        except Exception as exc:
            errors.append(f"Row {idx}: {exc}")
    return {"imported": added, "errors": errors}


def match_org_allowlist(ioc: Dict[str, Any], entries: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """Return the matching Org Allowlist entry for an IoC dict, or None."""
    if not entries:
        return None
    val_raw = str(ioc.get("value") or "").strip()
    val_low = val_raw.lower()
    ioc_type = str(ioc.get("ioc_type") or "").strip().lower()
    parsed_ip = None
    if ioc_type in {"ipv4", "ipv6"}:
        try:
            parsed_ip = ipaddress.ip_address(val_raw)
        except ValueError:
            parsed_ip = None
    url_host = ""
    if ioc_type == "url":
        try:
            url_host = (urlparse(val_raw).hostname or "").lower()
        except Exception:
            url_host = ""

    for entry in entries:
        kind = str(entry.get("kind", "")).lower()
        pat = str(entry.get("value", "")).strip().lower()
        if not pat:
            continue
        if kind == "domain":
            if ioc_type == "domain" and (val_low == pat or val_low.endswith("." + pat)):
                return entry
            if ioc_type == "url" and url_host and (url_host == pat or url_host.endswith("." + pat)):
                return entry
        elif kind == "ip":
            if parsed_ip is not None and val_low == pat:
                return entry
        elif kind == "cidr":
            if parsed_ip is not None:
                try:
                    if parsed_ip in ipaddress.ip_network(pat, strict=False):
                        return entry
                except ValueError:
                    continue
        elif kind == "url":
            if ioc_type == "url" and pat in val_low:
                return entry
        elif kind == "hash":
            if ioc_type in {"md5", "sha1", "sha256"} and val_low == pat:
                return entry
        elif kind == "keyword":
            if pat in val_low:
                return entry
    return None


# ---------------------------------------------------------------------------
# Plugin Enable/Disable State
# ---------------------------------------------------------------------------

def get_plugin_states(db_path: Optional[Path] = None) -> Dict[str, Dict[str, Any]]:
    with _connect(db_path) as conn:
        rows = conn.execute("SELECT plugin_id, enabled, config_json FROM plugin_state").fetchall()
    out: Dict[str, Dict[str, Any]] = {}
    for row in rows:
        try:
            cfg = json.loads(row["config_json"])
        except Exception:
            cfg = {}
        out[row["plugin_id"]] = {"enabled": bool(row["enabled"]), "config": cfg if isinstance(cfg, dict) else {}}
    return out


def set_plugin_enabled(
    plugin_id: str,
    enabled: bool,
    config: Optional[Dict[str, Any]] = None,
    db_path: Optional[Path] = None,
) -> Dict[str, Any]:
    clean_id = (plugin_id or "").strip()
    if not clean_id:
        raise ValueError("plugin_id is required.")
    cfg_json = json.dumps(config or {}, ensure_ascii=False)
    with _connect(db_path) as conn:
        conn.execute(
            """
            INSERT INTO plugin_state (plugin_id, enabled, config_json)
            VALUES (?, ?, ?)
            ON CONFLICT(plugin_id) DO UPDATE SET
                enabled = excluded.enabled,
                config_json = excluded.config_json
            """,
            (clean_id, 1 if enabled else 0, cfg_json),
        )
    return {"plugin_id": clean_id, "enabled": bool(enabled), "config": config or {}}
