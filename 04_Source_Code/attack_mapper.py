"""Stage 2A & 2B: MITRE ATT&CK Candidate Retrieval & Contextual Verification.

Reuses:
- `mitreattack-python` (`MitreAttackData`) for official ATT&CK Enterprise STIX loading
- `rank-bm25` (`BM25Okapi`) for Stage 2A lexical candidate retrieval
- `scikit-learn` TF-IDF cosine similarity for Stage 2B Mode C CPU verification
  (with optional `--verifier minilm` hook if `sentence-transformers` is installed,
  and optional `--verifier llm` hook delegating to `baselines.run_llm_baseline`).
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from mitreattack.stix20 import MitreAttackData
from rank_bm25 import BM25Okapi
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity

from ingest import AdvisoryDocument, SentenceSpan

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_KB_PATH = REPO_ROOT / "05_Data_or_Sample_Input" / "kb" / "enterprise-attack.json"
FALLBACK_KB_PATH = REPO_ROOT / "05_Data_or_Sample_Input" / "fixtures" / "sample_attack_mini.json"

_TOKEN_RE = re.compile(r"[a-z0-9][a-z0-9\-_/.]{1,}")
_EXPLICIT_TID_RE = re.compile(r"\b(T1\d{3}(?:\.\d{3})?)\b", flags=re.IGNORECASE)

_STOPWORDS = {
    "the", "and", "for", "that", "this", "with", "from", "are", "was", "were",
    "may", "can", "also", "have", "has", "had", "into", "over", "used", "use",
    "using", "such", "their", "them", "they", "which", "when", "where", "who",
    "will", "been", "being", "than", "then", "more", "most", "other", "some",
    "any", "all", "not", "but", "about", "after", "before", "during", "through",
    "within", "without", "across", "via", "per", "its", "his", "her", "our",
    "your", "you", "one", "two", "three", "may", "might", "could", "would",
    "should", "these", "those", "cisa", "advisory", "organization", "organizations",
    "recommend", "recommended", "recommendations", "mitigation", "mitigations",
    "http", "https", "www", "com", "org", "gov",
}

# Ignore boilerplate/mitigation/contact/TOC sections for implicit TTP mapping
_SKIP_SENTENCE_PREFIXES = (
    "see ",
    "for more information",
    "note:",
    "copyright",
    "disclaimer",
    "release date",
    "alert code",
    "last revised",
    "table of contents",
    "acknowledgments",
    "references",
    "report incidents",
    "contact ",
    "cve-",
    "md5:",
    "sha-1:",
    "sha-256:",
    "sha256:",
    "ipv4:",
    "domain:",
    "url:",
)

_THREAT_CUES = (
    "adversar", "actor", "threat", "attack", "malware", "ransomware", "payload",
    "exploit", "phish", "spearphish", "credential", "powershell", "script",
    "command", "encrypt", "exfiltrat", "lateral", "persistence", "privilege",
    "escalat", "evasion", "obfuscat", "disable", "shadow", "recovery", "service",
    "scheduled", "task", "registry", "wmi", "rdp", "ssh", "smb", "vpn", "brute",
    "dump", "lsass", "beacon", "c2", "c&c", "command and control", "backdoor",
    "trojan", "dropper", "loader", "proxy", "masquerad", "discovery", "scan",
    "enumerat", "account", "domain", "valid", "remote", "ingress", "transfer",
    "execute", "execution", "initial access", "manipulat", "delet", "log",
    "indicator", "compromise", "vulnerab", "hijack", "inject", "dll", "binary",
)


@dataclass(frozen=True)
class AttackTechnique:
    """Normalized non-deprecated Enterprise ATT&CK technique record."""

    attack_id: str
    name: str
    tactics: str
    description: str
    stix_id: str
    search_text: str


@dataclass
class MappedTTP:
    """ATT&CK technique grounded to a specific evidence sentence and span."""

    attack_id: str
    name: str
    tactic: str
    confidence: float
    bm25_score: float
    semantic_score: float
    verdict: str  # "verified" | "needs_analyst_review"
    match_method: str  # "explicit_id" | "hybrid_bm25_tfidf" | "hybrid_bm25_minilm"
    start_char: int
    end_char: int
    sentence_idx: int
    source_sentence: str
    justification: str

    def to_dict(self) -> Dict[str, object]:
        return asdict(self)


def resolve_kb_path(kb_path: Optional[str | Path] = None) -> Path:
    if kb_path is not None:
        p = Path(kb_path)
        if p.exists():
            return p
        raise FileNotFoundError(f"Requested ATT&CK KB not found: {p}")
    if DEFAULT_KB_PATH.exists():
        return DEFAULT_KB_PATH
    if FALLBACK_KB_PATH.exists():
        return FALLBACK_KB_PATH
    raise FileNotFoundError(
        "No MITRE ATT&CK STIX KB found. Run 05_Data_or_Sample_Input/fetch_data.py first."
    )


def _tokenize(text: str) -> List[str]:
    tokens = [t for t in _TOKEN_RE.findall(text.lower()) if t not in _STOPWORDS and len(t) > 2]
    return tokens


def _clean_description(desc: str) -> str:
    # Strip markdown links and citations common in ATT&CK STIX descriptions
    desc = re.sub(r"\(Citation:[^)]+\)", "", desc)
    desc = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", desc)
    desc = re.sub(r"\s+", " ", desc).strip()
    return desc


def load_attack_kb(kb_path: Optional[str | Path] = None) -> Tuple[List[AttackTechnique], Path]:
    """Load non-deprecated, non-revoked ATT&CK Enterprise techniques via mitreattack-python."""
    path = resolve_kb_path(kb_path)
    attack_data = MitreAttackData(str(path))
    raw_techniques = attack_data.get_techniques(remove_revoked_deprecated=True)

    techniques: List[AttackTechnique] = []
    seen_ids = set()
    for tech in raw_techniques:
        attack_id = None
        for ref in tech.get("external_references", []) or []:
            if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
                attack_id = ref["external_id"].strip().upper()
                break
        if not attack_id or not attack_id.startswith("T") or attack_id in seen_ids:
            continue
        seen_ids.add(attack_id)

        name = str(tech.get("name", attack_id)).strip()
        tactics_list = [
            p.get("phase_name", "").replace("-", " ").title()
            for p in (tech.get("kill_chain_phases", []) or [])
            if p.get("kill_chain_name") == "mitre-attack" and p.get("phase_name")
        ]
        tactics = ", ".join(dict.fromkeys(tactics_list)) if tactics_list else "Enterprise"
        desc = _clean_description(str(tech.get("description", "")))
        # Repeat name 3x for strong BM25 & TF-IDF title anchoring
        search_text = f"{name}. {name}. {name}. {tactics}. {desc[:1200]}"
        techniques.append(
            AttackTechnique(
                attack_id=attack_id,
                name=name,
                tactics=tactics,
                description=desc,
                stix_id=str(tech.get("id", "")),
                search_text=search_text,
            )
        )

    techniques.sort(key=lambda t: t.attack_id)
    return techniques, path


def _is_threat_relevant(sentence: str) -> bool:
    low = sentence.strip().lower()
    if len(low) < 25:
        return False
    if low.startswith(_SKIP_SENTENCE_PREFIXES):
        return False
    # Skip dense hash/IP indicator rows that carry no TTP prose
    if " | " in low and len(low.split(" | ")) >= 2 and re.search(r"[0-9a-f]{32,64}", low):
        return False
    if _EXPLICIT_TID_RE.search(sentence):
        return True
    return any(cue in low for cue in _THREAT_CUES)


class AttackMapper:
    """Two-stage BM25 retrieval + CPU contextual verifier for MITRE ATT&CK mapping."""

    def __init__(
        self,
        kb_path: Optional[str | Path] = None,
        verifier: str = "tfidf",
    ) -> None:
        self.techniques, self.kb_path = load_attack_kb(kb_path)
        self.by_id: Dict[str, AttackTechnique] = {t.attack_id: t for t in self.techniques}
        self.verifier = verifier

        # Stage 2A: BM25Okapi lexical retrieval index
        self._tokenized_corpus = [_tokenize(t.search_text) for t in self.techniques]
        self._bm25 = BM25Okapi(self._tokenized_corpus)

        # Stage 2B: Mode C TF-IDF cosine verifier (instant CPU default)
        self._tfidf_vectorizer = TfidfVectorizer(
            ngram_range=(1, 2),
            min_df=1,
            max_features=20000,
            stop_words="english",
            sublinear_tf=True,
        )
        self._tech_tfidf = self._tfidf_vectorizer.fit_transform(
            [t.search_text for t in self.techniques]
        )

        # Optional MiniLM sentence-transformers upgrade
        self._minilm_model = None
        self._tech_embeddings = None
        if verifier == "minilm":
            try:
                from sentence_transformers import SentenceTransformer

                self._minilm_model = SentenceTransformer("all-MiniLM-L6-v2")
                self._tech_embeddings = self._minilm_model.encode(
                    [f"{t.name}: {t.description[:400]}" for t in self.techniques],
                    normalize_embeddings=True,
                    show_progress_bar=False,
                )
            except Exception as exc:
                print(
                    f"[WARN] sentence-transformers unavailable ({exc}); "
                    "falling back to Mode C TF-IDF verifier."
                )
                self.verifier = "tfidf"

    def _score_sentence(
        self,
        sentence: str,
        top_k: int,
    ) -> List[Tuple[AttackTechnique, float, float, float]]:
        """Return top-k `(technique, combined_conf, norm_bm25, semantic_cos)`."""
        query_tokens = _tokenize(sentence)
        if not query_tokens:
            return []

        bm25_scores = self._bm25.get_scores(query_tokens)
        if len(bm25_scores) == 0:
            return []

        # Top-k candidate indices from BM25
        top_indices = sorted(
            range(len(bm25_scores)),
            key=lambda i: bm25_scores[i],
            reverse=True,
        )[:top_k]

        max_bm25 = max(float(bm25_scores[top_indices[0]]), 1e-6)
        if max_bm25 <= 0.0:
            return []

        if self.verifier == "minilm" and self._minilm_model is not None:
            sent_emb = self._minilm_model.encode(
                [sentence], normalize_embeddings=True, show_progress_bar=False
            )
            sem_all = (sent_emb @ self._tech_embeddings[top_indices].T).flatten()
        else:
            sent_vec = self._tfidf_vectorizer.transform([sentence])
            sem_all = cosine_similarity(sent_vec, self._tech_tfidf[top_indices]).flatten()

        results: List[Tuple[AttackTechnique, float, float, float]] = []
        for rank_idx, tech_idx in enumerate(top_indices):
            raw_b = max(0.0, float(bm25_scores[tech_idx]))
            if raw_b <= 0.0:
                continue
            # Smooth bounded BM25 score relative to a fixed corpus scale (avoids inflating weak sentences to 1.0)
            norm_b = min(1.0, raw_b / 40.0)
            sem = max(0.0, min(1.0, float(sem_all[rank_idx])))
            # Weighted uninflated hybrid score (cosine verifier carries primary weight)
            if self.verifier == "minilm":
                combined = 0.30 * norm_b + 0.70 * sem
            else:
                combined = 0.30 * norm_b + 0.70 * sem
            results.append((self.techniques[tech_idx], round(combined, 4), round(norm_b, 4), round(sem, 4)))

        results.sort(key=lambda x: x[1], reverse=True)
        return results

    def map_document(
        self,
        doc: AdvisoryDocument,
        top_k: int = 5,
        threshold: float = 0.35,
        review_floor: float = 0.15,
        min_cosine: float = 0.25,
    ) -> Tuple[List[MappedTTP], List[MappedTTP]]:
        """Map advisory sentences to `(verified_ttps, flagged_ttps)`."""
        best_verified: Dict[str, MappedTTP] = {}
        best_flagged: Dict[str, MappedTTP] = {}

        for sent in doc.sentences:
            self._process_sentence(
                sent=sent,
                top_k=top_k,
                threshold=threshold,
                review_floor=review_floor,
                min_cosine=min_cosine,
                best_verified=best_verified,
                best_flagged=best_flagged,
            )

        # Drop any flagged entry whose ID was verified elsewhere in the document
        for aid in list(best_flagged.keys()):
            if aid in best_verified:
                del best_flagged[aid]

        verified = sorted(best_verified.values(), key=lambda t: (-t.confidence, t.start_char, t.attack_id))
        flagged = sorted(best_flagged.values(), key=lambda t: (-t.confidence, t.start_char, t.attack_id))
        return verified, flagged

    def _process_sentence(
        self,
        sent: SentenceSpan,
        top_k: int,
        threshold: float,
        review_floor: float,
        min_cosine: float,
        best_verified: Dict[str, MappedTTP],
        best_flagged: Dict[str, MappedTTP],
    ) -> None:
        text = sent.text

        # 1. Explicit ATT&CK ID anchors (highest precision & directly grounded)
        explicit_ids = {m.group(1).upper() for m in _EXPLICIT_TID_RE.finditer(text)}
        for aid in explicit_ids:
            tech = self.by_id.get(aid)
            if tech is None:
                continue
            cand = MappedTTP(
                attack_id=tech.attack_id,
                name=tech.name,
                tactic=tech.tactics,
                confidence=0.98,
                bm25_score=1.0,
                semantic_score=1.0,
                verdict="verified",
                match_method="explicit_id",
                start_char=sent.start_char,
                end_char=sent.end_char,
                sentence_idx=sent.sent_idx,
                source_sentence=text,
                justification=f"Explicit ATT&CK ID anchor ({tech.attack_id}) cited in source text.",
            )
            prev = best_verified.get(aid)
            if prev is None or cand.confidence > prev.confidence:
                best_verified[aid] = cand

        # 2. Implicit Stage 2A (BM25) + Stage 2B (contextual cosine) mapping
        if not _is_threat_relevant(text):
            return

        # Skip pure reference rows that only list an ID and technique name without prose context
        candidates = self._score_sentence(text, top_k=top_k)
        method_tag = "hybrid_bm25_minilm" if self.verifier == "minilm" else "hybrid_bm25_tfidf"
        for tech, conf, norm_b, sem in candidates:
            if tech.attack_id in explicit_ids:
                continue
            # Require genuine contextual cosine overlap for implicit matches
            if conf >= threshold and sem >= min_cosine:
                cand = MappedTTP(
                    attack_id=tech.attack_id,
                    name=tech.name,
                    tactic=tech.tactics,
                    confidence=conf,
                    bm25_score=norm_b,
                    semantic_score=sem,
                    verdict="verified",
                    match_method=method_tag,
                    start_char=sent.start_char,
                    end_char=sent.end_char,
                    sentence_idx=sent.sent_idx,
                    source_sentence=text,
                    justification=(
                        f"Stage 2A/2B {self.verifier.upper()} match "
                        f"(BM25={norm_b:.2f}, cos={sem:.2f}, conf={conf:.2f} >= {threshold:.2f})."
                    ),
                )
                prev = best_verified.get(tech.attack_id)
                if prev is None or (prev.match_method != "explicit_id" and cand.confidence > prev.confidence):
                    best_verified[tech.attack_id] = cand
            elif conf >= review_floor and tech.attack_id not in best_verified:
                if conf >= threshold and sem < min_cosine:
                    reason = (
                        f"Below cosine floor (cos={sem:.2f} < {min_cosine:.2f}; "
                        f"combined={conf:.2f}, BM25={norm_b:.2f}) — flagged for analyst review."
                    )
                else:
                    reason = (
                        f"Below threshold (combined={conf:.2f} < {threshold:.2f}; "
                        f"BM25={norm_b:.2f}, cos={sem:.2f}) — flagged for analyst review."
                    )
                cand = MappedTTP(
                    attack_id=tech.attack_id,
                    name=tech.name,
                    tactic=tech.tactics,
                    confidence=conf,
                    bm25_score=norm_b,
                    semantic_score=sem,
                    verdict="needs_analyst_review",
                    match_method=method_tag,
                    start_char=sent.start_char,
                    end_char=sent.end_char,
                    sentence_idx=sent.sent_idx,
                    source_sentence=text,
                    justification=reason,
                )
                prev = best_flagged.get(tech.attack_id)
                if prev is None or cand.confidence > prev.confidence:
                    best_flagged[tech.attack_id] = cand
