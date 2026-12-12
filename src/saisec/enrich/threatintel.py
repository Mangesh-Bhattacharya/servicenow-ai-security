"""Mock threat-intelligence provider.

Simulates a TI lookup (VirusTotal / OTX / MISP style) with a deterministic,
offline reputation function so the prototype runs without external calls or API
keys. The ``lookup`` interface matches what a real provider adapter would expose
— swap the body for a cached HTTP client and keep the pipeline unchanged.
"""
from __future__ import annotations

import hashlib


class ThreatIntel:
    def __init__(self, malicious_rate: float = 0.25):
        self.malicious_rate = malicious_rate

    def _score(self, indicator: str) -> float:
        # Stable pseudo-reputation in [0,1] from a hash of the indicator.
        h = int(hashlib.sha256(indicator.encode()).hexdigest(), 16)
        return (h % 1000) / 1000.0

    def lookup(self, ioc_type: str, value: str) -> dict:
        """Return a verdict dict. ``malicious`` is a boolean; ``score`` 0..1."""
        s = self._score(f"{ioc_type}:{value}")
        malicious = s < self.malicious_rate
        return {
            "indicator": value,
            "type": ioc_type,
            "malicious": malicious,
            "score": round(1.0 - s if malicious else s, 3),
            "sources": ["mock-ti"] if malicious else [],
        }

    def enrich(self, iocs: dict[str, list[str]]) -> list[str]:
        """Return human-readable hit lines for malicious indicators only."""
        hits = []
        for kind, vals in iocs.items():
            if kind in ("email", "domain") and kind == "email":
                continue
            for v in vals:
                verdict = self.lookup(kind, v)
                if verdict["malicious"]:
                    hits.append(f"{kind}:{v} (score {verdict['score']})")
        return hits
