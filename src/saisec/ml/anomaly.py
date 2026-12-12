"""Unsupervised anomaly / beaconing detection.

IsolationForest over the shared feature vector flags incidents that are rare
relative to the baseline — useful for novel C2 beaconing and low-and-slow
exfiltration that signature rules miss. Trained only on incidents the analysts
dispositioned as false_positive/benign, so "normal" means "known-benign
traffic" and genuine threats score as outliers.

Scores are normalized to 0..1 (higher = more anomalous) via the training-set
score distribution, so downstream risk weighting is stable.
"""
from __future__ import annotations

from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest


class AnomalyDetector:
    def __init__(self, contamination: float = 0.1):
        self.model = IsolationForest(
            n_estimators=200, contamination=contamination, random_state=11
        )
        self._lo: float = -0.5
        self._hi: float = 0.5

    def fit(self, X_benign: np.ndarray) -> dict:
        self.model.fit(X_benign)
        raw = self.model.score_samples(X_benign)  # higher = more normal
        self._lo, self._hi = float(raw.min()), float(raw.max())
        return {"n_train": int(len(X_benign)), "score_range": [round(self._lo, 3), round(self._hi, 3)]}

    def anomaly_score(self, x: list[float]) -> float:
        raw = float(self.model.score_samples(np.array([x]))[0])
        # Invert + normalize: map [lo,hi] normal-ness to [1,0] anomaly.
        span = (self._hi - self._lo) or 1.0
        normness = (raw - self._lo) / span
        return float(max(0.0, min(1.0, 1.0 - normness)))

    def save(self, path: str) -> None:
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        joblib.dump({"model": self.model, "lo": self._lo, "hi": self._hi}, path)

    @classmethod
    def load(cls, path: str) -> "AnomalyDetector":
        d = joblib.load(path)
        o = cls()
        o.model, o._lo, o._hi = d["model"], d["lo"], d["hi"]
        return o
