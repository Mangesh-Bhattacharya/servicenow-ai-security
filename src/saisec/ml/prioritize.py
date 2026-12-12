"""Learning-to-rank style prioritizer.

Produces a scalar "work-me-first" score used to order the analyst queue. We use
a pointwise learning-to-rank formulation: a gradient-boosted regressor is
trained to predict a relevance target derived from ground truth —

    relevance = is_true_positive * attack_severity * asset_weight

— which teaches the model to float *real, high-impact, high-value-asset*
incidents to the top rather than merely "likely true". Pointwise keeps
dependencies light; the ``group``-aware (LambdaMART) variant is a drop-in if
lightgbm is available. Reported with NDCG@k on a held-out split.
"""
from __future__ import annotations

from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import GradientBoostingRegressor
from sklearn.model_selection import train_test_split


def _dcg(rels: np.ndarray) -> float:
    return float(np.sum(rels / np.log2(np.arange(2, len(rels) + 2))))


def ndcg_at_k(y_true: np.ndarray, y_score: np.ndarray, k: int = 10) -> float:
    order = np.argsort(y_score)[::-1][:k]
    ideal = np.argsort(y_true)[::-1][:k]
    idcg = _dcg(y_true[ideal])
    return round(_dcg(y_true[order]) / idcg, 3) if idcg > 0 else 0.0


class Prioritizer:
    def __init__(self):
        self.model: GradientBoostingRegressor | None = None

    def fit(self, X: np.ndarray, relevance: np.ndarray) -> dict:
        Xtr, Xte, ytr, yte = train_test_split(X, relevance, test_size=0.25, random_state=3)
        self.model = GradientBoostingRegressor(random_state=3, n_estimators=200, max_depth=3)
        self.model.fit(Xtr, ytr)
        pred = self.model.predict(Xte)
        return {
            "ndcg@10": ndcg_at_k(yte, pred, 10),
            "ndcg@25": ndcg_at_k(yte, pred, 25),
            "n_train": int(len(ytr)),
        }

    def rank_score(self, x: list[float]) -> float:
        assert self.model is not None
        return float(self.model.predict(np.array([x]))[0])

    def save(self, path: str) -> None:
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(self.model, path)

    @classmethod
    def load(cls, path: str) -> "Prioritizer":
        o = cls()
        o.model = joblib.load(path)
        return o
