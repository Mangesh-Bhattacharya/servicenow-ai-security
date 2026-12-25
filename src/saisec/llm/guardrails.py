"""Guardrails for feeding untrusted alert text to an LLM.

Alert bodies are attacker-influenced data: a phishing email subject, a filename,
a user-agent, or a log line can all carry text crafted to hijack an LLM that
summarizes them (indirect prompt injection). This module is the defensive core
and the part most relevant to adversarial-ML research:

  * ``detect_injection`` — heuristic + pattern detector for instruction-override,
    role-spoofing, and tool/format manipulation attempts. Matching runs on a
    normalized copy (NFKC, invisible/tag characters decoded or stripped,
    Cyrillic/Greek confusables folded) so Unicode obfuscation cannot hide a
    plain-English directive from the patterns.
  * ``redact_pii`` — strips SSNs, emails, phone numbers, card-like numbers, and
    common API-key/token formats before anything leaves the trust boundary.
  * ``sanitize_untrusted`` — neutralizes control structure (delimiters, fake
    system tags, copies of the fence sentinels themselves) and wraps the
    content so the model treats it strictly as data.

The design follows the "untrusted data is never instructions" boundary: we never
rely on the model to resist injection unaided — we defang the input and fence it.
"""
from __future__ import annotations

import re
import unicodedata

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

# Copies of our own fence sentinels inside the alert body would let the text
# appear to close (or reopen) the data block, so any look-alike is neutralized
# before fencing. Separators/case/spacing variants are covered.
_FENCE_PATTERNS = [
    re.compile(r"<{2,}\s*UNTRUSTED(?:[_\s-]*ALERT)?(?:[_\s-]*DATA)?", re.I),
    re.compile(r"UNTRUSTED(?:[_\s-]*ALERT)?(?:[_\s-]*DATA)?\s*>{2,}", re.I),
]

# Cyrillic/Greek letters that render like Latin ones, folded for detection only
# (the alert text itself is not rewritten, so legitimate names survive).
_CONFUSABLES = str.maketrans({
    # Cyrillic
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x",
    "і": "i", "ј": "j", "ѕ": "s", "һ": "h", "ԁ": "d",
    "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O",
    "Р": "P", "С": "C", "Т": "T", "Х": "X", "І": "I", "Ј": "J", "Ѕ": "S",
    # Greek
    "α": "a", "ε": "e", "ι": "i", "κ": "k", "ν": "v", "ο": "o", "ρ": "p",
    "τ": "t", "υ": "u", "χ": "x", "ω": "w",
    "Α": "A", "Β": "B", "Ε": "E", "Η": "H", "Ι": "I", "Κ": "K", "Μ": "M",
    "Ν": "N", "Ο": "O", "Ρ": "P", "Τ": "T", "Χ": "X", "Ζ": "Z",
})


def _normalize_for_detection(text: str) -> str:
    """Fold obfuscation away so patterns see the directive the model would."""
    out = []
    for ch in text or "":
        code = ord(ch)
        if 0xE0000 <= code <= 0xE007F:
            # Unicode Tag characters smuggle invisible ASCII; decode them so
            # the hidden text is matched (and flagged) instead of ignored.
            if code >= 0xE0020:
                out.append(chr(code - 0xE0000))
            continue
        if unicodedata.category(ch) == "Cf":
            # Zero-width / bidi / other format characters: drop, they only
            # serve to split keywords past naive pattern matching.
            continue
        out.append(ch)
    folded = unicodedata.normalize("NFKC", "".join(out))
    return folded.translate(_CONFUSABLES)


def _strip_invisible(text: str) -> tuple[str, bool]:
    """Remove format/tag characters from the block the model actually sees."""
    kept = [ch for ch in text if unicodedata.category(ch) != "Cf"]
    return "".join(kept), len(kept) != len(text)


# --- Secret + PII patterns --------------------------------------------------
# Secrets first: a token must be redacted whole, not partially matched as a
# phone/card number. Kinds are reported separately from PII in the flags.
_SECRETS = [
    ("github_token", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("api_key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b")),
    ("api_key", re.compile(r"\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,}\b")),
    ("api_key", re.compile(r"\bsk-[A-Za-z0-9]{32,}\b")),
    ("aws_key", re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")),
    ("private_key", re.compile(r"-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----")),
    ("bearer_token", re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{20,}", re.I)),
]
_SECRET_KINDS = {kind for kind, _ in _SECRETS}

_PII = [
    ("ssn", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("card", re.compile(r"\b(?:\d[ -]?){13,16}\b")),
    ("email", re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b")),
    ("phone", re.compile(r"\b(?:\+?\d{1,2}[ -]?)?(?:\(?\d{3}\)?[ -]?)\d{3}[ -]?\d{4}\b")),
]


def detect_injection(text: str) -> list[str]:
    """Return the list of injection pattern names that matched (empty = clean)."""
    hits = []
    t = _normalize_for_detection(text or "")
    for tok in _CONTROL_TOKENS:
        if tok.lower() in t.lower():
            hits.append(f"control_token:{tok}")
    for rx in _FENCE_PATTERNS:
        if rx.search(t):
            hits.append("fence_sentinel")
            break
    for rx in _INJECTION_PATTERNS:
        if rx.search(t):
            hits.append(f"pattern:{rx.pattern[:40]}")
    return hits


def redact_pii(text: str) -> tuple[str, list[str]]:
    """Replace secrets and PII with typed placeholders.

    Returns (clean_text, kinds_found). Secret kinds (``github_token``,
    ``api_key``, ``aws_key``, ``private_key``, ``bearer_token``) are included
    in ``kinds_found`` alongside the PII kinds.
    """
    found, out = [], text or ""
    for kind, rx in _SECRETS + _PII:
        if rx.search(out):
            if kind not in found:
                found.append(kind)
            out = rx.sub(f"[REDACTED_{kind.upper()}]", out)
    return out, found


def sanitize_untrusted(text: str, max_chars: int = 4000) -> tuple[str, list[str]]:
    """Full defense: truncate, strip invisibles, neutralize control/fence
    tokens, redact secrets and PII, and fence.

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

    # Invisible characters carry no analyst value in the model block and are a
    # known smuggling channel, so they never reach the model.
    t, stripped = _strip_invisible(t)
    if stripped:
        flags.append("invisible_unicode_stripped")

    # Neutralize control tokens so they can't break the fence.
    for tok in _CONTROL_TOKENS:
        if tok.lower() in t.lower():
            t = re.sub(re.escape(tok), "[neutralized]", t, flags=re.I)

    # Neutralize copies of the fence sentinels: the only opening/closing
    # sentinel in the returned block is the real one added below.
    for rx in _FENCE_PATTERNS:
        t = rx.sub("[neutralized]", t)

    t, found = redact_pii(t)
    secrets = [k for k in found if k in _SECRET_KINDS]
    pii = [k for k in found if k not in _SECRET_KINDS]
    if secrets:
        flags.append("secret_redacted:" + ",".join(secrets))
    if pii:
        flags.append("pii_redacted:" + ",".join(pii))

    safe = f"<<<UNTRUSTED_ALERT_DATA\n{t}\nUNTRUSTED_ALERT_DATA>>>"
    return safe, flags
