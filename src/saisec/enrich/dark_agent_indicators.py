"""Dark-Agent (Mythic C2) artifact detection.

Dark-Agent is a Mythic-framework C2 *agent* with an in-memory BOF/COFF loader,
targeting macOS/Linux, written against the Crystal runtime (see the baeseokjae
write-up). This module is purely DEFENSIVE: it scans incoming SIR incident text
and logs for the host- and network-side *indicators* such an implant leaves
behind, so the triage pipeline can flag and prioritize them. It contains no
implant, loader, or evasion code — only detection signatures.

Signals produced (``enrich_incident``):
  * has_bof_execution_pattern : in-memory module loading without disk execution
  * has_crystal_runtime       : Crystal-runtime artifacts (libcrystal, libevent)
  * jitter_score (0..1)        : OPSEC sleep/jitter beaconing characteristic
  * bof_artifact_count         : # distinct BOF indicators matched (ML feature)
  * crystal_runtime_confidence : 0..1 likelihood of Crystal runtime (ML feature)

Indicators are generic, published blue-team knowledge (MITRE ATT&CK, EDR vendor
reporting); matching them reveals nothing about how to build or evade the agent.
"""
from __future__ import annotations

import re

# --- BOF / in-memory execution indicators ----------------------------------
# Keyword -> weight toward "this is in-memory module loading, not disk exec".
_BOF_INDICATORS = {
    "bof_load": re.compile(r"\bbof[_-]?load\b", re.I),
    "coff": re.compile(r"\bCOFF\b"),
    "mmap": re.compile(r"\bmmap\b", re.I),
    "prot_exec": re.compile(r"\bPROT_EXEC\b"),
    "mprotect": re.compile(r"\bmprotect\b", re.I),
    "dlopen": re.compile(r"\bdlopen\b", re.I),
    "dlsym": re.compile(r"\bdlsym\b", re.I),
    "elf_inmem": re.compile(r"\bin-?memory\b.*\bELF\b|\bELF\b.*\bin-?memory\b", re.I),
}

# Strong combinations that are much more specific than a single keyword.
_BOF_STRONG = [
    ("mmap", "prot_exec"),      # allocate + mark executable
    ("mprotect", "prot_exec"),  # flip existing region to executable
]

# --- Crystal runtime indicators ---------------------------------------------
_CRYSTAL = {
    "libcrystal": (re.compile(r"\blibcrystal\b", re.I), 0.6),
    "libevent21": (re.compile(r"\blibevent-?2\.1\b", re.I), 0.3),
    "crystal_bt": (re.compile(r"\bcrystal\b.*\b(backtrace|runtime|spec)\b", re.I), 0.4),
    "gc_crystal": (re.compile(r"\b__crystal_(main|malloc|realloc)\b", re.I), 0.5),
}

# --- OPSEC jitter / adaptive sleep ------------------------------------------
_JITTER_PCT = re.compile(r"(?:±|\+/-|\bjitter\b[^0-9]{0,12})\s*(\d{1,3})\s*%", re.I)
_SLEEP_JITTER = re.compile(r"\bsleep[_ ]?time\b.*\bjitter\b|\bjitter\b.*\bsleep\b", re.I)
_ADAPTIVE = re.compile(r"\badaptive sleep\b|\bbackoff\b.*\bbeacon\b|\bbeacon\b.*\bbackoff\b", re.I)
_BEACON = re.compile(r"\bbeacon(ing)?\b|\bcall[- ]?back\b|\bcheck[- ]?in interval\b", re.I)


class DarkAgentEnricher:
    """Stateless enricher; one instance can be reused across incidents."""

    def _text(self, inc) -> str:
        parts = [inc.short_description or "", inc.description or "", inc.raw_alert or ""]
        # Observable values (filenames/paths) can carry indicators too.
        parts += [o.value for o in getattr(inc, "observables", [])]
        return " \n".join(parts)

    def _bof(self, text: str) -> tuple[bool, int, list[str]]:
        matched = [name for name, rx in _BOF_INDICATORS.items() if rx.search(text)]
        count = len(matched)
        strong = any(a in matched and b in matched for a, b in _BOF_STRONG)
        # A pattern is "BOF execution" if a strong combo fires, or an explicit
        # loader token (bof_load/COFF) appears, or >=2 corroborating indicators.
        has_pattern = strong or ("bof_load" in matched) or ("coff" in matched) or count >= 2
        return has_pattern, count, matched

    def _crystal(self, text: str) -> tuple[bool, float, list[str]]:
        conf, matched = 0.0, []
        for name, (rx, w) in _CRYSTAL.items():
            if rx.search(text):
                conf += w
                matched.append(name)
        conf = min(1.0, conf)
        return (conf >= 0.5 or "libcrystal" in matched), round(conf, 3), matched

    def _jitter(self, text: str) -> float:
        if not _BEACON.search(text) and not _SLEEP_JITTER.search(text):
            # No beaconing context — a stray "jitter" shouldn't score.
            if not _JITTER_PCT.search(text):
                return 0.0
        score = 0.0
        if _SLEEP_JITTER.search(text):
            score += 0.5
        m = _JITTER_PCT.search(text)
        if m:
            pct = min(100, int(m.group(1)))
            # Symmetric jitter in the ~10-50% band is the classic OPSEC profile.
            score += 0.3 + 0.2 * (1.0 - abs(pct - 30) / 70.0)
        if _ADAPTIVE.search(text):
            score += 0.3
        return round(min(1.0, score), 3)

    def enrich_incident(self, inc) -> dict:
        text = self._text(inc)
        has_bof, bof_count, bof_matched = self._bof(text)
        has_crystal, crystal_conf, crystal_matched = self._crystal(text)
        jitter = self._jitter(text)
        return {
            "has_bof_execution_pattern": has_bof,
            "has_crystal_runtime": has_crystal,
            "jitter_score": jitter,
            "bof_artifact_count": bof_count,
            "crystal_runtime_confidence": crystal_conf,
            "matched_indicators": {
                "bof": bof_matched,
                "crystal": crystal_matched,
            },
            # Convenience flag the pipeline/LLM can surface.
            "dark_agent_suspected": bool(
                (has_bof and (has_crystal or jitter >= 0.5)) or crystal_conf >= 0.6
            ),
        }
