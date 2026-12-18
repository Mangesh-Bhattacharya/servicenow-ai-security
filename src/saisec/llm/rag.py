"""Tiny retrieval layer over SOC runbooks.

TF-IDF + cosine retrieval (no external vector DB) so the prototype is self-
contained. Interface (``retrieve``) matches what a real embedding store would
expose, so swapping in FAISS/pgvector later touches only this file. Runbooks are
trusted content (authored by the SOC), unlike alert text — they are the grounding
the LLM is allowed to follow.
"""
from __future__ import annotations

from pathlib import Path

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity


class RunbookRAG:
    def __init__(self, runbook_dir: str = "data/runbooks"):
        self.dir = Path(runbook_dir)
        self.docs: list[tuple[str, str]] = []   # (name, text)
        self._vec: TfidfVectorizer | None = None
        self._mat = None
        self._load()

    def _load(self) -> None:
        files = sorted(self.dir.glob("*.md")) if self.dir.exists() else []
        self.docs = [(f.stem, f.read_text(encoding="utf-8")) for f in files]
        if self.docs:
            self._vec = TfidfVectorizer(stop_words="english", max_features=4000)
            self._mat = self._vec.fit_transform([d[1] for d in self.docs])

    def retrieve(self, query: str, k: int = 2) -> list[tuple[str, str, float]]:
        """Return [(name, snippet, score)] for the top-k runbooks."""
        if not self.docs or self._vec is None:
            return []
        q = self._vec.transform([query])
        sims = cosine_similarity(q, self._mat)[0]
        order = sims.argsort()[::-1][:k]
        out = []
        for i in order:
            if sims[i] <= 0:
                continue
            name, text = self.docs[i]
            out.append((name, text[:600], round(float(sims[i]), 3)))
        return out
