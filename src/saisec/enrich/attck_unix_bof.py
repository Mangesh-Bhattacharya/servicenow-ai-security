"""Unix/BOF-specific MITRE ATT&CK mappings.

Extends the base ``attack_map`` with techniques relevant to in-memory BOF/COFF
loaders and Unix process-memory tradecraft (as used by Dark-Agent and similar
Mythic agents). Importing this module registers the new techniques into the
shared ``attack_map.TECHNIQUES`` table so ``describe()`` and risk scoring see them.

ATT&CK naming note (official catalog, for portfolio accuracy):
  * T1129      = "Shared Modules"          (tactic: execution)
                 — the task brief called this "Share Memory Objects".
  * T1620      = "Reflective Code Loading"  (tactic: defense-evasion)
  * T1055.012  = "Process Hollowing"        (tactic: defense-evasion/priv-esc)
                 — the brief described ptrace//proc access, which maps more
                   precisely to the two sub-techniques added below. T1055.012 is
                   kept because the brief named it (process-injection family).
  * T1055.008  = "Ptrace System Calls"      (added for ptrace indicators)
  * T1055.009  = "Proc Memory"              (added for /proc/<pid>/mem access)
"""
from __future__ import annotations

import re

from .attack_map import TECHNIQUES

# Register names/tactics so the rest of the system can describe & score them.
UNIX_BOF_TECHNIQUES = {
    "T1129": ("Shared Modules", "execution"),
    "T1620": ("Reflective Code Loading", "defense-evasion"),
    "T1055.012": ("Process Hollowing", "defense-evasion"),
    "T1055.008": ("Ptrace System Calls", "defense-evasion"),
    "T1055.009": ("Proc Memory", "defense-evasion"),
}
TECHNIQUES.update(UNIX_BOF_TECHNIQUES)

# --- detection patterns -----------------------------------------------------
_BOF_LOADING = re.compile(r"\bbof[_-]?load\b|\bCOFF\b|\bin-?memory\b.*\b(module|object|ELF)\b", re.I)
_MMAP_EXEC = re.compile(r"\bmmap\b", re.I)
_PROT_EXEC = re.compile(r"\bPROT_EXEC\b")
_MPROTECT_EXEC = re.compile(r"\bmprotect\b", re.I)
_EXECVE = re.compile(r"\bexecve\b", re.I)
# dlopen/dlsym on a non-standard (writable/tmp/hidden) path.
_DL_NONSTD = re.compile(
    r"\bdl(open|sym)\b[^\n]*?(/tmp/|/dev/shm/|/var/tmp/|/\.[A-Za-z0-9_]|/private/tmp/)", re.I
)
_PTRACE = re.compile(r"\bptrace\b", re.I)
_PROC_MEM = re.compile(r"/proc/\d+/(mem|maps)\b|/proc/self/(mem|maps)\b", re.I)


def map_unix_bof(text: str, seed: list[str] | None = None) -> list[str]:
    """Return technique IDs implied by Unix/BOF indicators in ``text``.

    ``seed`` is merged first (e.g. the base attack_map output) so callers can
    chain: ``map_unix_bof(text, seed=map_to_attack(...))``.
    """
    t = text or ""
    out: list[str] = list(seed or [])

    def add(tid: str) -> None:
        if tid not in out:
            out.append(tid)

    # T1129 Shared Modules: any BOF/COFF in-memory module loading.
    if _BOF_LOADING.search(t) or (_MMAP_EXEC.search(t) and _PROT_EXEC.search(t)):
        add("T1129")

    # T1620 Reflective Code Loading: dlopen/dlsym on non-standard path, or a
    # region made executable (mprotect/mmap + PROT_EXEC) with no execve present.
    exec_flip = (_MPROTECT_EXEC.search(t) or _MMAP_EXEC.search(t)) and _PROT_EXEC.search(t)
    if _DL_NONSTD.search(t) or (exec_flip and not _EXECVE.search(t)):
        add("T1620")

    # Process-memory tradecraft.
    if _PTRACE.search(t):
        add("T1055.012")   # requested in the brief
        add("T1055.008")   # precise: ptrace system calls
    if _PROC_MEM.search(t):
        add("T1055.012")
        add("T1055.009")   # precise: /proc/<pid>/mem

    return out
