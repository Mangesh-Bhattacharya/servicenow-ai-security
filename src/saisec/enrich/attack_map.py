"""Lightweight MITRE ATT&CK mapping.

A keyword/rule layer maps alert text and category onto ATT&CK technique IDs.
This is deliberately transparent (auditable, no black box) — in production you
would back it with the official ATT&CK STIX bundle and/or a trained classifier.
The ``TECHNIQUES`` table carries the human-readable name + tactic for reporting.
"""
from __future__ import annotations

import re

# id -> (name, tactic)
TECHNIQUES = {
    "T1566.001": ("Spearphishing Attachment", "initial-access"),
    "T1204.002": ("Malicious File", "execution"),
    "T1059.001": ("PowerShell", "execution"),
    "T1071.001": ("Web Protocols (C2)", "command-and-control"),
    "T1095": ("Non-Application Layer Protocol", "command-and-control"),
    "T1573": ("Encrypted Channel", "command-and-control"),
    "T1046": ("Network Service Discovery", "discovery"),
    "T1018": ("Remote System Discovery", "discovery"),
    "T1041": ("Exfiltration Over C2 Channel", "exfiltration"),
    "T1567.002": ("Exfiltration to Cloud Storage", "exfiltration"),
    "T1003.001": ("LSASS Memory", "credential-access"),
    "T1110": ("Brute Force", "credential-access"),
}

# Regex keyword -> technique id
_KEYWORDS = [
    (re.compile(r"\bpowershell|encoded command|iex\b", re.I), "T1059.001"),
    (re.compile(r"\bphish|attachment|lure\b", re.I), "T1566.001"),
    (re.compile(r"\bbeacon|ja3|c2|callback\b", re.I), "T1071.001"),
    (re.compile(r"\btls|encrypted channel\b", re.I), "T1573"),
    (re.compile(r"\bport scan|nmap|service discovery\b", re.I), "T1046"),
    (re.compile(r"\bexfil|data transfer out|upload to\b", re.I), "T1041"),
    (re.compile(r"\bmimikatz|lsass|credential dump\b", re.I), "T1003.001"),
    (re.compile(r"\bbrute.?force|password spray\b", re.I), "T1110"),
]

_CAT_DEFAULT = {
    "malware": ["T1204.002", "T1059.001"],
    "phishing": ["T1566.001"],
    "c2": ["T1071.001", "T1573"],
    "recon": ["T1046", "T1018"],
    "exfiltration": ["T1041", "T1567.002"],
}


def map_to_attack(text: str, category: str = "unknown", seed: list[str] | None = None) -> list[str]:
    """Return a de-duplicated, ordered list of technique IDs."""
    out: list[str] = list(seed or [])
    for rx, tid in _KEYWORDS:
        if rx.search(text or "") and tid not in out:
            out.append(tid)
    for tid in _CAT_DEFAULT.get(category, []):
        if tid not in out:
            out.append(tid)
    return out


def describe(technique_id: str) -> str:
    name, tactic = TECHNIQUES.get(technique_id, ("Unknown", "unknown"))
    return f"{technique_id} {name} ({tactic})"
