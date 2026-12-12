"""Supervised false-positive reduction.

Learns P(false positive) from analyst dispositions — the single highest-value
model in a SOC, because it directly cuts alert fatigue. Gradient-boosted trees
over the shared feature vector; calibrated probabilities; persisted with joblib.

Also exposes ``top_contributors`` for per-incident explainability (permutation-
free, using the model's feature importances scaled by the incident's deviation
from the training mean) so analysts see *why* something was down-ranked.
"""
from __future__ import annotations

from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import GradientBoostingClassifier
from sklearn.calibration import CalibratedClassifierCV
from sklearn.model_selection import train_test_split
from sklearn.metrics import roc_auc_score, average_precision_score

from .features import FEATURE_NAMES


class FalsePositiveClassifier:
    def __init__(self):
        self.model: CalibratedClassifierCV | None = None
        self._mean: np.ndarray | None = None
        self._importances: np.ndarray | None = None

    def fit(self, X: np.ndarray, y: np.ndarray) -> dict:
        """y = 1 for false_positive, 0 otherwise."""
        Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.25, random_state=7, stratify=y)
        base = GradientBoostingClassifier(random_state=7, n_estimators=150, max_depth=3)
        self.model = CalibratedClassifierCV(base, cv=3, method="isotonic")
        self.model.fit(Xtr, ytr)
        # Importances from an uncalibrated fit (calibration wrapper hides them).
        base.fit(Xtr, ytr)
        self._importances = base.feature_importances_
        self._mean = X.mean(axis=0)
        p = self.model.predict_proba(Xte)[:, 1]
        return {
            "roc_auc": round(float(roc_auc_score(yte, p)), 3),
            "pr_auc": round(float(average_precision_score(yte, p)), 3),
            "n_train": int(len(ytr)), "n_test": int(len(yte)),
        }

    def predict_proba(self, x: list[float]) -> float:
        assert self.model is not None, "model not loaded"
        return float(self.model.predict_proba(np.array([x]))[:, 1][0])

    def top_contributors(self, x: list[float], k: int = 3) -> list[tuple[str, float]]:
        if self._importances is None or self._mean is None:
            return []
        dev = np.abs(np.array(x) - self._mean)
        contrib = self._importances * (dev / (dev.max() + 1e-9))
        idx = np.argsort(contrib)[::-1][:k]
        return [(FEATURE_NAMES[i], round(float(contrib[i]), 3)) for i in idx]

    def save(self, path: str) -> None:
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        joblib.dump({"model": self.model, "mean": self._mean, "imp": self._importances}, path)

    @classmethod
    def load(cls, path: str) -> "FalsePositiveClassifier":
        d = joblib.load(path)
        o = cls()
        o.model, o._mean, o._importances = d["model"], d["mean"], d["imp"]
        return o
