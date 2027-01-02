"""CTI-Verify v4.6 — Universal Local / OpenAI-Compatible AI Provider & KB Freshness Manager.

Separate from frozen `openrouter_client.py` (which remains untouched).
Supports:
- On-demand localhost probing for Ollama (127.0.0.1:11434) and LM Studio (127.0.0.1:1234)
  with proxy bypass and short 0.5s timeouts (air-gap safe).
- User-configured OpenAI-compatible `/v1/chat/completions` endpoint with memory-only optional key.
- Hard anti-hallucination TTP verification reusing `attack_mapper.verify_hybrid_llm_selections`.
- Offline Knowledge Base freshness metadata (`get_kb_freshness_status`).
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

_THIS_DIR = Path(__file__).resolve().parent
_REPO_ROOT = _THIS_DIR.parent
_KB_DIR = _REPO_ROOT / "05_Data_or_Sample_Input" / "kb"
_FIXTURES_DIR = _REPO_ROOT / "05_Data_or_Sample_Input" / "fixtures"


def _local_opener() -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(urllib.request.ProxyHandler({}))


def probe_local_providers(timeout: float = 0.5) -> Dict[str, Any]:
    """Probe localhost Ollama & LM Studio servers cleanly with zero external network calls."""
    opener = _local_opener()
    ollama: Dict[str, Any] = {
        "provider": "ollama",
        "label": "Ollama (Local)",
        "base_url": "http://127.0.0.1:11434/v1",
        "available": False,
        "models": [],
    }
    try:
        with opener.open("http://127.0.0.1:11434/api/tags", timeout=timeout) as resp:
            if resp.status == 200:
                data = json.loads(resp.read().decode("utf-8", errors="replace"))
                models = [str(m.get("name", "")) for m in (data.get("models") or []) if m.get("name")]
                ollama["available"] = True
                ollama["models"] = models
    except Exception:
        ollama["available"] = False

    lmstudio: Dict[str, Any] = {
        "provider": "lmstudio",
        "label": "LM Studio (Local)",
        "base_url": "http://127.0.0.1:1234/v1",
        "available": False,
        "models": [],
    }
    try:
        with opener.open("http://127.0.0.1:1234/v1/models", timeout=timeout) as resp:
            if resp.status == 200:
                data = json.loads(resp.read().decode("utf-8", errors="replace"))
                models = [str(m.get("id", "")) for m in (data.get("data") or []) if m.get("id")]
                lmstudio["available"] = True
                lmstudio["models"] = models
    except Exception:
        lmstudio["available"] = False

    return {
        "ollama": ollama,
        "lmstudio": lmstudio,
        "any_available": bool(ollama["available"] or lmstudio["available"]),
        "probed_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


def validate_provider_config(base_url: str, model: str) -> Tuple[str, str]:
    """Validate OpenAI-compatible provider URL and model name; return (completions_url, model)."""
    raw_url = (base_url or "").strip().rstrip("/")
    clean_model = (model or "").strip()
    if not raw_url:
        raise ValueError("Custom provider base_url is required.")
    parsed = urlparse(raw_url)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValueError(f"Invalid provider base_url '{raw_url}': must start with http:// or https://.")
    if not clean_model:
        raise ValueError("Custom provider model name is required.")

    if raw_url.endswith("/chat/completions"):
        completions_url = raw_url
    elif raw_url.endswith("/v1"):
        completions_url = f"{raw_url}/chat/completions"
    else:
        completions_url = f"{raw_url}/v1/chat/completions"
    return completions_url, clean_model


def _extract_json_object(raw_text: str) -> Optional[Dict[str, Any]]:
    text = (raw_text or "").strip()
    if not text:
        return None
    if text.startswith("```"):
        lines = text.splitlines()
        if lines and lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]
        text = "\n".join(lines).strip()
    try:
        obj = json.loads(text)
        return obj if isinstance(obj, dict) else None
    except Exception:
        start = text.find("{")
        end = text.rfind("}")
        if start >= 0 and end > start:
            try:
                obj = json.loads(text[start : end + 1])
                return obj if isinstance(obj, dict) else None
            except Exception:
                return None
    return None


def run_custom_provider_ttp_verification(
    doc: Any,
    mapper: Any,
    base_url: str,
    model: str,
    api_key: Optional[str] = None,
    timeout: float = 45.0,
) -> Tuple[List[Any], List[Any], Dict[str, Any]]:
    """Run constrained TTP verification against any OpenAI-compatible endpoint.

    Shortlists top-25 candidates locally via `mapper` and enforces 0-hallucination
    grounding via `attack_mapper.verify_hybrid_llm_selections`.
    """
    from attack_mapper import verify_hybrid_llm_selections

    completions_url, clean_model = validate_provider_config(base_url, model)
    # Local shortlist using underlying offline mapper
    base_verified, base_flagged = mapper.map_document(doc, top_k=5)
    shortlist_by_id: Dict[str, Any] = {}
    for cand in list(base_verified) + list(base_flagged):
        if cand.attack_id not in shortlist_by_id:
            shortlist_by_id[cand.attack_id] = cand
        if len(shortlist_by_id) >= 25:
            break

    narrative_sents = [s for s in doc.sentences if getattr(s, "section_role", "threat_narrative") == "threat_narrative"]
    if not narrative_sents:
        narrative_sents = list(doc.sentences)
    sent_slice = narrative_sents[:60]
    sent_by_idx = {s.sent_idx: s for s in sent_slice}

    cand_lines = [f"- {c.attack_id}: {c.name} ({c.tactic})" for c in shortlist_by_id.values()]
    sent_lines = [f"[{s.sent_idx}] {s.text[:260]}" for s in sent_slice]
    prompt = (
        "Select ONLY verified MITRE ATT&CK techniques supported by the numbered sentences.\n"
        "Return strict JSON: {\"verified_ttps\": [{\"attack_id\": \"TXXXX\", \"sentence_idx\": 0, \"reason\": \"...\"}]}\n"
        "Do NOT invent IDs outside the candidate list.\n\n"
        f"CANDIDATES:\n{chr(10).join(cand_lines)}\n\n"
        f"SENTENCES:\n{chr(10).join(sent_lines)}"
    )

    body = json.dumps(
        {
            "model": clean_model,
            "messages": [
                {"role": "system", "content": "You are a strict CTI verifier. Respond with valid JSON only."},
                {"role": "user", "content": prompt},
            ],
            "temperature": 0.0,
        }
    ).encode("utf-8")

    headers = {"Content-Type": "application/json"}
    if api_key and api_key.strip():
        headers["Authorization"] = f"Bearer {api_key.strip()}"

    req = urllib.request.Request(completions_url, data=body, headers=headers, method="POST")
    host = (urlparse(completions_url).hostname or "").lower()
    if host in {"127.0.0.1", "localhost", "::1"}:
        resp_ctx = _local_opener().open(req, timeout=timeout)
    else:
        resp_ctx = urllib.request.urlopen(req, timeout=timeout)
    with resp_ctx as resp:
        payload = json.loads(resp.read().decode("utf-8", errors="replace"))

    choices = payload.get("choices") or []
    content = ""
    if choices and isinstance(choices[0], dict):
        content = str((choices[0].get("message") or {}).get("content") or "")

    parsed = _extract_json_object(content)
    accepted, rejected_n = verify_hybrid_llm_selections(
        parsed=parsed,
        shortlist_by_id=shortlist_by_id,
        sent_by_idx=sent_by_idx,
        kb_by_id=mapper.by_id,
        model_label=f"custom:{clean_model}",
    )
    meta = {
        "endpoint": completions_url,
        "model": clean_model,
        "shortlist_count": len(shortlist_by_id),
        "accepted_count": len(accepted),
        "hallucinations_rejected": rejected_n,
    }
    accepted_ids = {t.attack_id for t in accepted}
    flagged = [c for c in shortlist_by_id.values() if c.attack_id not in accepted_ids]
    return accepted, flagged, meta


def _file_meta(path: Path) -> Dict[str, Any]:
    if not path.exists():
        return {"exists": False, "size_bytes": 0, "last_modified": None, "path": str(path)}
    st = path.stat()
    return {
        "exists": True,
        "size_bytes": st.st_size,
        "last_modified": datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "path": str(path),
    }


def get_kb_freshness_status(mapper: Any = None, benign_filter: Any = None) -> Dict[str, Any]:
    """Return offline freshness metadata for ATT&CK STIX, MISP Warninglists, LOLRMM & caches."""
    attack_path = _KB_DIR / "enterprise-attack.json"
    lolrmm_path = _KB_DIR / "rmm_tools.json"
    lolrmm_fallback = _FIXTURES_DIR / "lolrmm_fallback.json"
    ab_cache_path = _KB_DIR / "attack_bert_cache.npz"

    misp_count = 0
    misp_size = 0
    misp_mtime: Optional[str] = None
    misp_path = "pymispwarninglists (installed package)"
    if benign_filter is not None:
        misp_count = len(benign_filter._fast.warninglists)
    else:
        try:
            from pymispwarninglists import WarningLists

            wl = WarningLists()
            misp_count = len(wl.warninglists)
        except Exception:
            misp_count = 0
    try:
        import pymispwarninglists

        mp = Path(pymispwarninglists.__file__).resolve().parent / "data" / "misp-warninglists" / "lists"
        if mp.exists():
            misp_path = str(mp)
            newest_mtime = 0.0
            for jf in mp.rglob("*.json"):
                try:
                    st = jf.stat()
                    misp_size += st.st_size
                    if st.st_mtime > newest_mtime:
                        newest_mtime = st.st_mtime
                except OSError:
                    continue
            if newest_mtime > 0:
                misp_mtime = datetime.fromtimestamp(newest_mtime, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except Exception:
        pass

    lolrmm_count = len(benign_filter.lolrmm_domains) if benign_filter is not None else 0
    if lolrmm_count == 0:
        for cand in (lolrmm_path, lolrmm_fallback):
            if cand.exists():
                try:
                    raw = json.loads(cand.read_text(encoding="utf-8", errors="replace"))
                    if isinstance(raw, list):
                        lolrmm_count = len(raw)
                        break
                except Exception:
                    continue

    attack_count = len(mapper.techniques) if mapper is not None else 0
    proc_count = getattr(mapper, "procedure_count", 0) if mapper is not None else 0
    if (attack_count == 0 or proc_count == 0) and ab_cache_path.exists():
        try:
            import numpy as np

            with np.load(ab_cache_path, allow_pickle=False) as z:
                if attack_count == 0 and "n_tech" in z.files:
                    attack_count = int(z["n_tech"][0])
                if attack_count == 0 and "desc_embeddings" in z.files:
                    attack_count = int(z["desc_embeddings"].shape[0])
                if proc_count == 0 and "proc_embeddings" in z.files:
                    proc_count = int(z["proc_embeddings"].shape[0])
        except Exception:
            pass
    if attack_count == 0 and attack_path.exists():
        try:
            raw_kb = json.loads(attack_path.read_text(encoding="utf-8", errors="replace"))
            objs = raw_kb.get("objects") or []
            attack_count = sum(
                1 for o in objs
                if o.get("type") == "attack-pattern" and not o.get("revoked") and not o.get("x_mitre_deprecated")
            )
            if proc_count == 0:
                proc_count = sum(
                    1 for o in objs
                    if o.get("type") == "relationship" and o.get("relationship_type") == "uses"
                )
        except Exception:
            pass

    return {
        "checked_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "items": [
            {
                "id": "mitre_attack",
                "name": "MITRE ATT&CK Enterprise STIX",
                "count_label": f"{attack_count or 'Cached'} techniques · {proc_count or '4,090+'} procedures",
                "count": attack_count,
                **_file_meta(attack_path),
            },
            {
                "id": "attack_bert_cache",
                "name": "ATTACK-BERT Vector Cache (.npz)",
                "count_label": "Offline dense procedure & description index",
                "count": attack_count,
                **_file_meta(ab_cache_path),
            },
            {
                "id": "misp_warninglists",
                "name": "CIRCL MISP Warninglists",
                "count_label": f"{misp_count} warninglists + CIDR index",
                "count": misp_count,
                "exists": misp_count > 0,
                "size_bytes": misp_size,
                "last_modified": misp_mtime,
                "path": misp_path,
            },
            {
                "id": "lolrmm_catalog",
                "name": "LOLRMM Dual-Use RMM Catalog",
                "count_label": f"{lolrmm_count} catalog entries",
                "count": lolrmm_count,
                **_file_meta(lolrmm_path if lolrmm_path.exists() else lolrmm_fallback),
            },
        ],
    }
