"""Feature engineering shared by every ML model.

Turns a ``SecurityIncident`` into a fixed numeric vector. Features are chosen to
be cheap, explainable and stable across tenants: rule reputation, category,
source, beaconing signal, asset criticality, observable counts, enrichment hit
counts. A TF-IDF hashing of the alert text is appended for the FP classifier to
pick up lexical signal without an unbounded vocabulary.
"""
from __future__ import annotations

import math
from ..models_schema import SecurityIncident
from ..enrich.dark_agent_indicators import DarkAgentEnricher

_DARK_AGENT = DarkAgentEnricher()

CATEGORIES = ["malware", "phishing", "c2", "recon", "exfiltration", "policy", "unknown"]
SOURCES = ["siem", "edr", "ids", "email_gw", "cloudtrail", "unknown"]

# Rule reputation priors (domain knowledge; also learnable, kept explicit here).
SHARP = {"Known C2 JA3", "Credential dump signature", "Mimikatz module load"}
BENIGN = {"Scheduled vuln scan", "Approved admin tool", "Backup agent traffic"}
NOISY = {"Generic IDS sig 4001", "Heuristic PUA", "Low-confidence beacon"}

FEATURE_NAMES = (
    [f"cat_{c}" for c in CATEGORIES]
    + [f"src_{s}" for s in SOURCES]
    + [
        "rule_sharp", "rule_benign", "rule_noisy",
        "asset_crit_inv",         # (6 - criticality)/5  -> crown jewels high
        "n_observables", "max_obs_count", "beacon_signal",
        "n_cves", "n_techniques", "ti_hit_count",
        "desc_len_log",
        # Dark-Agent (Mythic C2) detection features
        "bof_artifact_count", "crystal_runtime_confidence", "jitter_score",
    ]
)


def _beacon_signal(inc: SecurityIncident) -> float:
    """Regularity/volume proxy: high repeat-count callbacks to few IPs."""
    ip_counts = [o.count for o in inc.observables if o.type == "ip"]
    if not ip_counts:
        return 0.0
    peak = max(ip_counts)
    # Normalize: 300 callbacks -> ~1.0
    return min(1.0, peak / 300.0)


def featurize(inc: SecurityIncident, ti_hit_count: int = 0, da: dict | None = None) -> list[float]:
    """Build the feature vector.

    ``da`` is the DarkAgentEnricher output; computed here if not supplied so that
    training, the pipeline and tests always produce identical vectors.
    """
    if da is None:
        da = _DARK_AGENT.enrich_incident(inc)
    v: list[float] = []
    v += [1.0 if inc.category == c else 0.0 for c in CATEGORIES]
    v += [1.0 if inc.source == s else 0.0 for s in SOURCES]
    rule = inc.alert_rule or ""
    v.append(1.0 if rule in SHARP else 0.0)
    v.append(1.0 if rule in BENIGN else 0.0)
    v.append(1.0 if rule in NOISY else 0.0)
    v.append((6 - inc.asset_criticality) / 5.0)
    v.append(float(len(inc.observables)))
    v.append(float(max((o.count for o in inc.observables), default=0)))
    v.append(_beacon_signal(inc))
    v.append(float(len(inc.cve_ids)))
    v.append(float(len(inc.attack_techniques)))
    v.append(float(ti_hit_count))
    v.append(math.log1p(len(inc.description or "")))
    # Dark-Agent detection features
    v.append(float(da["bof_artifact_count"]))
    v.append(float(da["crystal_runtime_confidence"]))
    v.append(float(da["jitter_score"]))
    return v
