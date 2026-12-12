"""Composite, asset-aware risk scoring.

Blends five signals into a 0..100 score that drives queue ordering and the
recommended ServiceNow priority:

  * ML true-positive confidence (1 - P(false positive))
  * anomaly score (beaconing / rare behavior)
  * threat-intel corroboration
  * CVE exploitation risk (CVSS + EPSS)
  * ATT&CK tactic severity (late-chain tactics weigh more)

All weighted and then multiplied by an asset-criticality factor, so the same
alert on a crown-jewel host outranks it on a sandbox. Weights are explicit and
returned in the explanation for auditability.
"""
from __future__ import annotations

from .enrich.attack_map import TECHNIQUES

WEIGHTS = {
    "tp_confidence": 0.30,
    "anomaly": 0.20,
    "threat_intel": 0.20,
    "cve": 0.15,
    "attack": 0.15,
}

# Later kill-chain tactics are more damaging if real.
_TACTIC_SEVERITY = {
    "initial-access": 0.5,
    "execution": 0.6,
    "discovery": 0.4,
    "credential-access": 0.85,
    "command-and-control": 0.8,
    "exfiltration": 1.0,
    "defense-evasion": 0.75,       # reflective loading, process injection/hollowing
    "privilege-escalation": 0.8,
    "unknown": 0.3,
}


def _attack_severity(techniques: list[str]) -> float:
    if not techniques:
        return 0.0
    sev = [_TACTIC_SEVERITY.get(TECHNIQUES.get(t, ("", "unknown"))[1], 0.3) for t in techniques]
    return max(sev)


def _asset_factor(criticality: int) -> float:
    # criticality 1 (crown-jewel) -> 1.3x ; 5 (sandbox) -> 0.7x
    return {1: 1.3, 2: 1.15, 3: 1.0, 4: 0.85, 5: 0.7}.get(criticality, 1.0)


def composite_risk(
    *,
    fp_probability: float,
    anomaly_score_norm: float,      # pre-normalized to 0..1
    ti_hit_count: int,
    cve_risk_0_1: float,
    techniques: list[str],
    asset_criticality: int,
) -> tuple[float, dict]:
    ti = min(1.0, ti_hit_count / 3.0)
    attack = _attack_severity(techniques)
    components = {
        "tp_confidence": 1.0 - fp_probability,
        "anomaly": max(0.0, min(1.0, anomaly_score_norm)),
        "threat_intel": ti,
        "cve": cve_risk_0_1,
        "attack": attack,
    }
    base = sum(WEIGHTS[k] * v for k, v in components.items())
    factor = _asset_factor(asset_criticality)
    score = round(min(100.0, base * factor * 100.0), 1)
    explanation = {
        "weights": WEIGHTS,
        "components": {k: round(v, 3) for k, v in components.items()},
        "asset_factor": factor,
        "base_0_1": round(base, 3),
    }
    return score, explanation
