"""Stage 2A & 2B: MITRE ATT&CK Retrieval, Bi-Encoder Verification & Cross-Encoder Reranking.

Reuses:
- `mitreattack-python` (`MitreAttackData`) for official ATT&CK Enterprise STIX loading
- `rank-bm25` (`BM25Okapi`) for Stage 2A lexical candidate retrieval
- `scikit-learn` TF-IDF vectorized sparse matrix multiplication (Mode C-Fast, <0.5s/report)
- `sentence-transformers` `all-MiniLM-L6-v2` cached bi-encoder (Mode C-Semantic)
- `sentence-transformers` `CrossEncoder("cross-encoder/ms-marco-MiniLM-L-6-v2")` reranker (Mode C-Rerank)
"""

from __future__ import annotations

import math
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import numpy as np
from mitreattack.stix20 import MitreAttackData
from rank_bm25 import BM25Okapi
from sklearn.feature_extraction.text import TfidfVectorizer

from ingest import AdvisoryDocument, SentenceSpan, load_advisory_blind, redact_attack_markers

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_KB_PATH = REPO_ROOT / "05_Data_or_Sample_Input" / "kb" / "enterprise-attack.json"
FALLBACK_KB_PATH = REPO_ROOT / "05_Data_or_Sample_Input" / "fixtures" / "sample_attack_mini.json"
EMBED_CACHE_DIR = REPO_ROOT / "05_Data_or_Sample_Input" / "kb"

_TOKEN_RE = re.compile(r"[a-z0-9][a-z0-9\-_/.]{1,}")
_EXPLICIT_TID_RE = re.compile(r"\b(T1\d{3}(?:\.\d{3})?)\b", flags=re.IGNORECASE)

_STOPWORDS = {
    "the", "and", "for", "that", "this", "with", "from", "are", "was", "were",
    "may", "can", "also", "have", "has", "had", "into", "over", "used", "use",
    "using", "such", "their", "them", "they", "which", "when", "where", "who",
    "will", "been", "being", "than", "then", "more", "most", "other", "some",
    "any", "all", "not", "but", "about", "after", "before", "during", "through",
    "within", "without", "across", "via", "per", "its", "his", "her", "our",
    "your", "you", "one", "two", "three", "might", "could", "would",
    "should", "these", "those", "cisa", "advisory", "organization", "organizations",
    "recommend", "recommended", "recommendations", "mitigation", "mitigations",
    "http", "https", "www", "com", "org", "gov",
}

_SKIP_SENTENCE_PREFIXES = (
    "see ", "for more information", "note:", "copyright", "disclaimer",
    "release date", "alert code", "last revised", "table of contents",
    "acknowledgments", "references", "report incidents", "contact ",
    "cve-", "md5:", "sha-1:", "sha-256:", "sha256:", "ipv4:", "domain:", "url:",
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
    attack_id: str
    name: str
    tactics: str
    description: str
    stix_id: str
    search_text: str


@dataclass
class MappedTTP:
    attack_id: str
    name: str
    tactic: str
    confidence: float
    bm25_score: float
    semantic_score: float
    verdict: str
    match_method: str
    start_char: int
    end_char: int
    sentence_idx: int
    source_sentence: str
    justification: str

    def to_dict(self) -> Dict[str, object]:
        return asdict(self)


def default_min_cosine_for(verifier: str) -> float:
    if verifier == "minilm":
        return 0.65
    if verifier == "rerank":
        return 0.40
    return 0.25


def default_threshold_for(verifier: str) -> float:
    if verifier == "minilm":
        return 0.65
    if verifier == "rerank":
        return 0.42
    return 0.35


def _sigmoid(x: float) -> float:
    if x >= 0:
        z = math.exp(-min(x, 30.0))
        return 1.0 / (1.0 + z)
    z = math.exp(max(x, -30.0))
    return z / (1.0 + z)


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
    raise FileNotFoundError("No MITRE ATT&CK STIX KB found. Run `cti-verify fetch` first.")


def _tokenize(text: str) -> List[str]:
    return [t for t in _TOKEN_RE.findall(text.lower()) if t not in _STOPWORDS and len(t) > 2]


def _clean_description(desc: str) -> str:
    desc = re.sub(r"\(Citation:[^)]+\)", "", desc)
    desc = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", desc)
    return re.sub(r"\s+", " ", desc).strip()


def load_attack_kb(kb_path: Optional[str | Path] = None) -> Tuple[List[AttackTechnique], Path]:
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
    if " | " in low and len(low.split(" | ")) >= 2 and re.search(r"[0-9a-f]{32,64}", low):
        return False
    if _EXPLICIT_TID_RE.search(sentence):
        return True
    return any(cue in low for cue in _THREAT_CUES)


class AttackMapper:
    """Two-stage BM25 + TF-IDF / MiniLM / Cross-Encoder Reranker for ATT&CK mapping."""

    def __init__(
        self,
        kb_path: Optional[str | Path] = None,
        verifier: str = "tfidf",
    ) -> None:
        self.techniques, self.kb_path = load_attack_kb(kb_path)
        self.by_id: Dict[str, AttackTechnique] = {t.attack_id: t for t in self.techniques}
        self.verifier = verifier
        self.fallback_reason: Optional[str] = None

        # Stage 2A: BM25Okapi lexical retrieval index
        self._tokenized_corpus = [_tokenize(t.search_text) for t in self.techniques]
        self._bm25 = BM25Okapi(self._tokenized_corpus)

        # Stage 2B fast default: pre-fit TF-IDF vectorizer & L2-normalized sparse matrix ONCE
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
        self._tech_tfidf_T = self._tech_tfidf.T.tocsc()

        # Bi-encoder (`all-MiniLM-L6-v2`) & Cross-Encoder (`ms-marco-MiniLM-L-6-v2`)
        self._minilm_model = None
        self._tech_embeddings: Optional[np.ndarray] = None
        self._cross_encoder = None
        if verifier in {"minilm", "rerank"}:
            self._init_minilm()
        if verifier == "rerank" and self.verifier == "rerank":
            self._init_cross_encoder()

    def _embedding_cache_path(self) -> Path:
        kb_size = self.kb_path.stat().st_size if self.kb_path.exists() else 0
        return EMBED_CACHE_DIR / f"minilm_attack_embeddings_{len(self.techniques)}_{kb_size}.npz"

    def _init_minilm(self) -> None:
        try:
            from sentence_transformers import SentenceTransformer

            self._minilm_model = SentenceTransformer("all-MiniLM-L6-v2", device="cpu")
            cache_path = self._embedding_cache_path()
            if cache_path.exists():
                loaded = np.load(cache_path)
                emb = loaded["embeddings"]
                if emb.shape[0] == len(self.techniques):
                    self._tech_embeddings = emb
                    return

            texts = [f"{t.name}: {t.tactics}. {t.description[:450]}" for t in self.techniques]
            emb = self._minilm_model.encode(
                texts, batch_size=64, normalize_embeddings=True, show_progress_bar=False
            )
            self._tech_embeddings = np.asarray(emb, dtype=np.float32)
            try:
                EMBED_CACHE_DIR.mkdir(parents=True, exist_ok=True)
                np.savez_compressed(cache_path, embeddings=self._tech_embeddings)
            except Exception:
                pass
        except Exception as exc:
            self.fallback_reason = str(exc)
            print(f"[WARN] MiniLM unavailable ({exc}); falling back to TF-IDF.")
            self.verifier = "tfidf"

    def _init_cross_encoder(self) -> None:
        try:
            from sentence_transformers import CrossEncoder

            self._cross_encoder = CrossEncoder("cross-encoder/ms-marco-MiniLM-L-6-v2", device="cpu")
        except Exception as exc:
            self.fallback_reason = str(exc)
            print(f"[WARN] CrossEncoder unavailable ({exc}); falling back to MiniLM bi-encoder.")
            self.verifier = "minilm"

    def score_document_candidates(
        self,
        doc: AdvisoryDocument,
        top_k: int = 5,
        max_rerank_pairs: int = 80,
    ) -> Tuple[Dict[str, MappedTTP], List[MappedTTP]]:
        explicit_map: Dict[str, MappedTTP] = {}
        relevant_sents: List[SentenceSpan] = []

        for sent in doc.sentences:
            text = sent.text
            for m in _EXPLICIT_TID_RE.finditer(text):
                aid = m.group(1).upper()
                tech = self.by_id.get(aid)
                if tech is None or aid in explicit_map:
                    continue
                explicit_map[aid] = MappedTTP(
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
            if _is_threat_relevant(text):
                relevant_sents.append(sent)

        if not relevant_sents:
            return explicit_map, []

        sent_texts = [s.text for s in relevant_sents]

        if self.verifier in {"minilm", "rerank"} and self._minilm_model is not None and self._tech_embeddings is not None:
            sent_emb = np.asarray(
                self._minilm_model.encode(sent_texts, batch_size=32, normalize_embeddings=True, show_progress_bar=False),
                dtype=np.float32,
            )
            # Single vectorized matrix multiply across all sentences x all techniques
            sim_matrix = sent_emb @ self._tech_embeddings.T
            method_tag = "hybrid_bm25_rerank" if self.verifier == "rerank" else "hybrid_bm25_minilm"
            b_weight, s_weight = 0.25, 0.75
        else:
            sent_tfidf = self._tfidf_vectorizer.transform(sent_texts)
            # Single vectorized sparse matrix multiply (fast: <0.1s per advisory!)
            sim_matrix = (sent_tfidf @ self._tech_tfidf_T).toarray()
            method_tag = "hybrid_bm25_tfidf"
            b_weight, s_weight = 0.30, 0.70

        implicit_candidates: List[MappedTTP] = []
        for idx, sent in enumerate(relevant_sents):
            sim_row = sim_matrix[idx]
            # Fast top-k candidate selection combining semantic matrix & quick lexical BM25
            k_cand = min(top_k, len(self.techniques))
            top_indices = np.argpartition(sim_row, -k_cand)[-k_cand:]
            top_indices = top_indices[np.argsort(sim_row[top_indices])[::-1]]

            query_tokens = _tokenize(sent.text)
            bm25_scores = self._bm25.get_scores(query_tokens) if query_tokens else None

            for tech_idx in top_indices:
                tech = self.techniques[int(tech_idx)]
                if tech.attack_id in explicit_map:
                    continue
                sem = max(0.0, min(1.0, float(sim_row[tech_idx])))
                raw_b = max(0.0, float(bm25_scores[tech_idx])) if bm25_scores is not None else 0.0
                norm_b = min(1.0, raw_b / 40.0)
                combined = round(b_weight * norm_b + s_weight * sem, 4)
                implicit_candidates.append(
                    MappedTTP(
                        attack_id=tech.attack_id,
                        name=tech.name,
                        tactic=tech.tactics,
                        confidence=combined,
                        bm25_score=round(norm_b, 4),
                        semantic_score=round(sem, 4),
                        verdict="pending",
                        match_method=method_tag,
                        start_char=sent.start_char,
                        end_char=sent.end_char,
                        sentence_idx=sent.sent_idx,
                        source_sentence=sent.text,
                        justification="",
                    )
                )

        # Stage 2B-2: Lightweight CPU Cross-Encoder Reranking over top bi-encoder pairs
        if self.verifier == "rerank" and self._cross_encoder is not None and implicit_candidates:
            # Keep best candidate per unique ATT&CK technique first to cover breadth efficiently
            best_by_tid: Dict[str, MappedTTP] = {}
            for cand in implicit_candidates:
                prev = best_by_tid.get(cand.attack_id)
                if prev is None or cand.confidence > prev.confidence:
                    best_by_tid[cand.attack_id] = cand
            top_unique = sorted(best_by_tid.values(), key=lambda c: c.confidence, reverse=True)[:max_rerank_pairs]
            pairs = [
                (
                    c.source_sentence[:360],
                    f"{c.name} ({c.tactic}): {self.by_id[c.attack_id].description[:260]}",
                )
                for c in top_unique
            ]
            logits = self._cross_encoder.predict(pairs, batch_size=32, show_progress_bar=False)
            reranked: List[MappedTTP] = []
            for cand, logit in zip(top_unique, logits):
                prob = _sigmoid(float(logit))
                blended = round(0.35 * cand.confidence + 0.65 * prob, 4)
                cand.semantic_score = round(prob, 4)
                cand.confidence = blended
                cand.match_method = "hybrid_bm25_rerank"
                reranked.append(cand)
            return explicit_map, reranked

        return explicit_map, implicit_candidates

    def apply_thresholds(
        self,
        explicit_map: Dict[str, MappedTTP],
        implicit_candidates: List[MappedTTP],
        threshold: Optional[float] = None,
        review_floor: float = 0.15,
        min_cosine: Optional[float] = None,
    ) -> Tuple[List[MappedTTP], List[MappedTTP]]:
        eff_thr = default_threshold_for(self.verifier) if threshold is None else threshold
        eff_min_cos = default_min_cosine_for(self.verifier) if min_cosine is None else min_cosine
        best_verified: Dict[str, MappedTTP] = dict(explicit_map)
        best_flagged: Dict[str, MappedTTP] = {}

        for cand in implicit_candidates:
            aid = cand.attack_id
            if aid in explicit_map:
                continue
            if cand.confidence >= eff_thr and cand.semantic_score >= eff_min_cos:
                item = MappedTTP(
                    attack_id=aid,
                    name=cand.name,
                    tactic=cand.tactic,
                    confidence=cand.confidence,
                    bm25_score=cand.bm25_score,
                    semantic_score=cand.semantic_score,
                    verdict="verified",
                    match_method=cand.match_method,
                    start_char=cand.start_char,
                    end_char=cand.end_char,
                    sentence_idx=cand.sentence_idx,
                    source_sentence=cand.source_sentence,
                    justification=(
                        f"Stage 2A/2B {self.verifier.upper()} match "
                        f"(BM25={cand.bm25_score:.2f}, cos={cand.semantic_score:.2f}, "
                        f"conf={cand.confidence:.2f} >= {eff_thr:.2f})."
                    ),
                )
                prev = best_verified.get(aid)
                if prev is None or (prev.match_method != "explicit_id" and item.confidence > prev.confidence):
                    best_verified[aid] = item
            elif cand.confidence >= review_floor and aid not in best_verified:
                if cand.confidence >= eff_thr and cand.semantic_score < eff_min_cos:
                    reason = (
                        f"Below cosine floor (cos={cand.semantic_score:.2f} < {eff_min_cos:.2f}; "
                        f"combined={cand.confidence:.2f}, BM25={cand.bm25_score:.2f}) — flagged for analyst review."
                    )
                else:
                    reason = (
                        f"Below threshold (combined={cand.confidence:.2f} < {eff_thr:.2f}; "
                        f"BM25={cand.bm25_score:.2f}, cos={cand.semantic_score:.2f}) — flagged for analyst review."
                    )
                item = MappedTTP(
                    attack_id=aid,
                    name=cand.name,
                    tactic=cand.tactic,
                    confidence=cand.confidence,
                    bm25_score=cand.bm25_score,
                    semantic_score=cand.semantic_score,
                    verdict="needs_analyst_review",
                    match_method=cand.match_method,
                    start_char=cand.start_char,
                    end_char=cand.end_char,
                    sentence_idx=cand.sentence_idx,
                    source_sentence=cand.source_sentence,
                    justification=reason,
                )
                prev = best_flagged.get(aid)
                if prev is None or item.confidence > prev.confidence:
                    best_flagged[aid] = item

        for aid in list(best_flagged.keys()):
            if aid in best_verified:
                del best_flagged[aid]

        verified = sorted(best_verified.values(), key=lambda t: (-t.confidence, t.start_char, t.attack_id))
        flagged = sorted(best_flagged.values(), key=lambda t: (-t.confidence, t.start_char, t.attack_id))
        return verified, flagged

    def map_document(
        self,
        doc: AdvisoryDocument,
        top_k: int = 5,
        threshold: Optional[float] = None,
        review_floor: float = 0.15,
        min_cosine: Optional[float] = None,
    ) -> Tuple[List[MappedTTP], List[MappedTTP]]:
        explicit_map, implicit_candidates = self.score_document_candidates(doc, top_k=top_k)
        return self.apply_thresholds(
            explicit_map=explicit_map,
            implicit_candidates=implicit_candidates,
            threshold=threshold,
            review_floor=review_floor,
            min_cosine=min_cosine,
        )


__all__ = [
    "AttackTechnique",
    "MappedTTP",
    "AttackMapper",
    "load_attack_kb",
    "resolve_kb_path",
    "default_min_cosine_for",
    "default_threshold_for",
    "redact_attack_markers",
    "load_advisory_blind",
]
