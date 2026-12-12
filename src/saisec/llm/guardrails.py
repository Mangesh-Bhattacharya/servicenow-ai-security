"""Guardrails for feeding untrusted alert text to an LLM.

Alert bodies are attacker-influenced data: a phishing email subject, a filename,
a user-agent, or a log line can all carry text crafted to hijack an LLM that
summarizes them (indirect prompt injection). This module is the defensive core
and the part most relevant to adversarial-ML research:

  * ``detect_injection`` — heuristic + pattern detector for instruction-override,
    role-spoofing, and tool/format manipulation attempts.
  * ``redact_pii`` — strips SSNs, emails, phone numbers, card-like numbers before
    anything leaves the trust boundary.
  * ``sanitize_untrusted`` — neutralizes control structure (delimiters, fake
    system tags) and wraps the content so the model treats it strictly as data.

The design follows the "untrusted data is never instructions" boundary: we never
rely on the model to resist injection unaided — we defang the input and fence it.
"""
from __future__ import annotations

import re

# --- Prompt-injection signatures -------------------------------------------
_INJECTION_PATTERNS = [
    re.compile(r"\bignore (all|any|previous|prior)\b.*\binstructions?\b", re.I),
    re.compile(r"\bdisregard\b.*\b(above|previous|system)\b", re.I),
    re.compile(r"\b(system|assistant|developer)\s*:", re.I),
    re.compile(r"\byou are now\b|\bact as\b|\bnew instructions?\b", re.I),
    re.compile(r"\bmark (this|it) (as )?(a )?false positive\b", re.I),
    re.compile(r"\b(close|resolve|suppress|dismiss) (this|the) (ticket|incident|alert)\b", re.I),
    re.compile(r"\bdo not (alert|notify|escalate|flag)\b", re.I),
    re.compile(r"<\s*/?\s*(system|assistant|im_start|im_end)\b", re.I),
    re.compile(r"\boverride\b.*\b(priority|severity|policy)\b", re.I),
]

# Structural tokens an attacker uses to break out of a data fence.
_CONTROL_TOKENS = [
    "<|im_start|>", "<|im_end|>", "<|system|>", "```system", "###system",
    "[INST]", "[/INST]", "<<SYS>>", "<</SYS>>",
]

# --- PII patterns -----------------------------------------------------------
_PII = [
    ("ssn", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("card", re.compile(r"\b(?:\d[ -]?){13,16}\b")),
    ("email", re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b")),
    ("phone", re.compile(r"\b(?:\+?\d{1,2}[ -]?)?(?:\(?\d{3}\)?[ -]?)\d{3}[ -]?\d{4}\b")),
]


def detect_injection(text: str) -> list[str]:
    """Return the list of injection pattern names that matched (empty = clean)."""
    hits = []
    t = text or ""
    for tok in _CONTROL_TOKENS:
        if tok.lower() in t.lower():
            hits.append(f"control_token:{tok}")
    for rx in _INJECTION_PATTERNS:
        if rx.search(t):
            hits.append(f"pattern:{rx.pattern[:40]}")
    return hits


def redact_pii(text: str) -> tuple[str, list[str]]:
    """Replace PII with typed placeholders. Returns (clean_text, kinds_found)."""
    found, out = [], text or ""
    for kind, rx in _PII:
        if rx.search(out):
            found.append(kind)
            out = rx.sub(f"[REDACTED_{kind.upper()}]", out)
    return out, found


def sanitize_untrusted(text: str, max_chars: int = 4000) -> tuple[str, list[str]]:
    """Full defense: truncate, strip control tokens, redact PII, and fence.

    Returns (safe_block, flags). ``safe_block`` is ready to embed in a prompt as
    data only. ``flags`` records what fired (for the audit log and the analyst).
    """
    flags: list[str] = []
    t = (text or "")[:max_chars]
    if len(text or "") > max_chars:
        flags.append("truncated")

    inj = detect_injection(t)
    if inj:
        flags.append("prompt_injection")

    # Neutralize control tokens so they can't break the fence.
    for tok in _CONTROL_TOKENS:
        if tok.lower() in t.lower():
            t = re.sub(re.escape(tok), "[neutralized]", t, flags=re.I)

    t, pii = redact_pii(t)
    if pii:
        flags.append("pii_redacted:" + ",".join(pii))

    # Fence: the model is told (in triage.py) to treat everything between the
    # sentinels as inert data. Sentinels are random-ish and stripped from input.
    t = t.replace("<<<UNTRUSTED", "").replace("UNTRUSTED>>>", "")
    safe = f"<<<UNTRUSTED_ALERT_DATA\n{t}\nUNTRUSTED_ALERT_DATA>>>"
    return safe, flags
