"""CVE risk contribution.

Combines CVSS base severity with an EPSS-style exploitation probability. Both
are mocked deterministically here; the function signature is what you'd keep
when wiring the real NVD + FIRST EPSS feeds. Returns a 0..1 risk contribution.
"""
from __future__ import annotations

import hashlib


def _pseudo(cve: str, salt: str) -> float:
    h = int(hashlib.sha256(f"{salt}:{cve}".encode()).hexdigest(), 16)
    return (h % 1000) / 1000.0


def cve_risk(cve_ids: list[str]) -> tuple[float, dict]:
    """Return (risk_0_1, detail). Uses the max across CVEs (worst-case)."""
    if not cve_ids:
        return 0.0, {}
    detail = {}
    best = 0.0
    for cve in cve_ids:
        cvss = round(3.0 + 7.0 * _pseudo(cve, "cvss"), 1)      # 3.0..10.0
        epss = round(_pseudo(cve, "epss"), 3)                   # 0..1
        # Weight exploitation probability heavily — a high-CVSS bug nobody
        # exploits is lower operational risk than a medium one under active use.
        risk = 0.4 * (cvss / 10.0) + 0.6 * epss
        detail[cve] = {"cvss": cvss, "epss": epss, "risk": round(risk, 3)}
        best = max(best, risk)
    return round(best, 3), detail
