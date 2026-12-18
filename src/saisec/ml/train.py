"""Train and persist all three ML models from the synthetic dataset.

Run: ``python -m saisec.ml.train``  (writes to ``artifacts/``)
Prints held-out metrics for each model so quality is visible, not assumed.
"""
from __future__ import annotations

import json
from pathlib import Path

import numpy as np

from ..servicenow.mock_data import generate
from ..models_schema import Disposition
from ..enrich.attack_map import TECHNIQUES
from .features import featurize
from .fp_classifier import FalsePositiveClassifier
from .anomaly import AnomalyDetector
from .prioritize import Prioritizer

_TACTIC_SEV = {
    "credential-access": 0.85, "command-and-control": 0.8, "exfiltration": 1.0,
    "execution": 0.6, "initial-access": 0.5, "discovery": 0.4, "unknown": 0.3,
}


def _attack_sev(techs: list[str]) -> float:
    if not techs:
        return 0.3
    return max(_TACTIC_SEV.get(TECHNIQUES.get(t, ("", "unknown"))[1], 0.3) for t in techs)


def build_matrices(incidents):
    X, y_fp, rel, benign_rows = [], [], [], []
    for inc in incidents:
        f = featurize(inc)
        X.append(f)
        is_fp = 1 if inc.disposition == Disposition.FALSE_POSITIVE else 0
        y_fp.append(is_fp)
        is_tp = 1.0 if inc.disposition == Disposition.TRUE_POSITIVE else 0.0
        asset_w = (6 - inc.asset_criticality) / 5.0
        rel.append(is_tp * _attack_sev(inc.attack_techniques) * (0.5 + 0.5 * asset_w))
        if inc.disposition in (Disposition.FALSE_POSITIVE, Disposition.BENIGN):
            benign_rows.append(f)
    return (np.array(X), np.array(y_fp), np.array(rel), np.array(benign_rows))


def main(model_dir: str = "artifacts", n: int = 600, seed: int = 1337) -> dict:
    incidents = generate(n, seed)
    X, y_fp, rel, Xb = build_matrices(incidents)

    fp = FalsePositiveClassifier()
    fp_metrics = fp.fit(X, y_fp)
    fp.save(f"{model_dir}/fp_classifier.joblib")

    an = AnomalyDetector(contamination=0.12)
    an_metrics = an.fit(Xb)
    an.save(f"{model_dir}/anomaly.joblib")

    pr = Prioritizer()
    pr_metrics = pr.fit(X, rel)
    pr.save(f"{model_dir}/prioritizer.joblib")

    n_dark = sum(1 for i in incidents if i.u_c2_agent == "dark-agent")
    metrics = {
        "fp_classifier": fp_metrics,
        "anomaly": an_metrics,
        "prioritizer": pr_metrics,
        "dataset": {
            "n": len(incidents),
            "dark_agent_incidents": n_dark,
            "dark_agent_pct": round(100 * n_dark / len(incidents), 1),
            "n_features": len(X[0]),
        },
    }
    Path(model_dir).mkdir(parents=True, exist_ok=True)
    Path(f"{model_dir}/metrics.json").write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    return metrics


if __name__ == "__main__":
    print(json.dumps(main(), indent=2))
