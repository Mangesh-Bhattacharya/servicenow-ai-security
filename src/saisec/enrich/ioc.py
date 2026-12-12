"""IOC extraction from free-text alert bodies.

Pulls IPv4s, domains, URLs, SHA-256 hashes, emails and CVE ids out of untrusted
text using defanging-aware regexes. Defanged IOCs (``1.2.3[.]4``, ``hxxp://``)
are re-fanged before matching — attackers and analysts both defang, and missing
them loses coverage.
"""
from __future__ import annotations

import re

_RE = {
    "ip": re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
    "hash_sha256": re.compile(r"\b[a-fA-F0-9]{64}\b"),
    "url": re.compile(r"\bhttps?://[^\s\"'<>]+", re.I),
    "email": re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b"),
    "domain": re.compile(r"\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\b"),
    "cve": re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I),
}

# Private / link-local / doc ranges we don't treat as external IOCs.
_NON_ROUTABLE = (
    re.compile(r"^(10|127)\."),
    re.compile(r"^192\.168\."),
    re.compile(r"^172\.(1[6-9]|2\d|3[01])\."),
    re.compile(r"^169\.254\."),
)


def _refang(text: str) -> str:
    return (
        text.replace("[.]", ".").replace("(.)", ".")
        .replace("[dot]", ".").replace("hxxp", "http").replace("hXXp", "http")
    )


def _routable(ip: str) -> bool:
    return not any(p.match(ip) for p in _NON_ROUTABLE)


def extract_iocs(text: str) -> dict[str, list[str]]:
    """Return {ioc_type: [values]} with duplicates removed, order-stable."""
    t = _refang(text or "")
    found: dict[str, list[str]] = {}
    for kind, rx in _RE.items():
        seen, vals = set(), []
        for m in rx.findall(t):
            v = m.lower() if kind in ("domain", "email", "url", "cve") else m
            if kind == "ip" and not _routable(v):
                continue
            if kind == "domain" and ("@" in text and v in text.split("@")[-1][:len(v)]):
                pass  # keep; domain-from-email is still useful context
            if v not in seen:
                seen.add(v)
                vals.append(v)
        if vals:
            found[kind] = vals
    return found
