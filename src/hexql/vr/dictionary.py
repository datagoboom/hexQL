"""The dangerous-API dictionary — the frozen domain artifact (DESIGN_V2 §6.2).

A curated human prior, versioned here (a Python module rather than YAML to avoid a runtime
dep; the shape is identical and could be YAML-loaded later). Each sink API maps to one or
more (arg, meaning, category) triples — some APIs are dangerous in two ways at once
(`sprintf` is both an unbounded write and a format-string sink).

`arg` is 1-based and is the hook the Phase 6 value slicer targets (`sink.arg[N]`).
`unbounded` flags APIs dangerous with no size argument at all.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

DICT_VERSION = "2026-12-02"


@dataclass(frozen=True)
class ArgOfInterest:
    n: int
    meaning: str
    category: str
    unbounded: bool = False


# api -> list of (arg, meaning, category)
SINKS: dict[str, list[ArgOfInterest]] = {
    "memcpy":   [ArgOfInterest(3, "size", "MEM_COPY")],
    "memmove":  [ArgOfInterest(3, "size", "MEM_COPY")],
    "strcpy":   [ArgOfInterest(2, "src", "MEM_COPY", unbounded=True)],
    "strcat":   [ArgOfInterest(2, "src", "MEM_COPY", unbounded=True)],
    "gets":     [ArgOfInterest(1, "dest", "MEM_COPY", unbounded=True)],
    "sprintf":  [ArgOfInterest(1, "dest", "MEM_COPY", unbounded=True),
                 ArgOfInterest(2, "fmt", "FORMAT_STRING")],
    "vsprintf": [ArgOfInterest(1, "dest", "MEM_COPY", unbounded=True),
                 ArgOfInterest(2, "fmt", "FORMAT_STRING")],
    "printf":   [ArgOfInterest(1, "fmt", "FORMAT_STRING")],
    "fprintf":  [ArgOfInterest(2, "fmt", "FORMAT_STRING")],
    "system":   [ArgOfInterest(1, "command", "CMD_EXEC")],
    "popen":    [ArgOfInterest(1, "command", "CMD_EXEC")],
    "execve":   [ArgOfInterest(1, "path", "CMD_EXEC")],
    "execl":    [ArgOfInterest(1, "path", "CMD_EXEC")],
    "malloc":   [ArgOfInterest(1, "size", "MEM_ALLOC")],
    "calloc":   [ArgOfInterest(2, "size", "MEM_ALLOC")],
    "realloc":  [ArgOfInterest(2, "size", "MEM_ALLOC")],
    "reallocarray": [ArgOfInterest(2, "size", "MEM_ALLOC")],
    "alloca":   [ArgOfInterest(1, "size", "MEM_ALLOC")],
    "free":     [ArgOfInterest(1, "ptr", "MEM_FREE")],
    "mprotect": [ArgOfInterest(3, "prot", "CODE_EXEC")],
    "dlopen":   [ArgOfInterest(1, "path", "CODE_EXEC")],
    # output-buffer APIs: the dangerous arg is the caller buffer the callee FILLS, which has a
    # hard minimum size and no length parameter. realpath(3) writes the canonical path (up to
    # PATH_MAX) into arg 2 — a buffer smaller than PATH_MAX is a stack/heap overflow. Caught by
    # the dest-size primitive + MIN_DEST (readlink/getcwd take a size arg, so are NOT here).
    "realpath": [ArgOfInterest(2, "dest", "MEM_COPY", unbounded=True)],
}

# minimum required destination size (bytes) for output-buffer sinks with no length arg — the
# callee may write up to this many bytes, so a fixed destination smaller than it can overflow.
PATH_MAX = 4096
MIN_DEST: dict[str, int] = {"realpath": PATH_MAX}

# write-destination arg (1-based) for copy sinks — the buffer that RECEIVES bytes (distinct
# from arg_of_interest, which is the size/src). The T2 slicer resolves this operand to a
# fixed-size stack buffer so the tool can state "copy into stack[N]" and whether the length
# provably fits — the mechanical half of the fixed-buffer-vs-variable-length overflow pattern.
DEST_ARG: dict[str, int] = {
    "memcpy": 1, "memmove": 1, "strcpy": 1, "strcat": 1,
    "gets": 1, "sprintf": 1, "vsprintf": 1, "realpath": 2,
}

# untrusted-input sources: api -> category
SOURCES: dict[str, str] = {
    "recv": "NETWORK", "recvfrom": "NETWORK", "read": "FILE", "fread": "FILE",
    "fgets": "FILE", "getenv": "ENV", "scanf": "STDIN", "gets": "STDIN",
}

# ---- the guard dictionary (§6, Tier C) --------------------------------------
# The *check* half of the model: sinks are dangerous operations, guards are the checks that
# gate them. Composition (an entry->sink path that AVOIDS a matching guard is the lead, §12)
# is Phase 4; here we enumerate guard call sites, symmetric with sinks. api -> guard kind.
GUARDS: dict[str, str] = {
    # mutual exclusion / critical sections (race analysis, C2b)
    "pthread_mutex_lock": "lock", "pthread_mutex_trylock": "lock",
    "pthread_rwlock_wrlock": "lock", "pthread_rwlock_rdlock": "lock",
    "pthread_spin_lock": "lock", "sem_wait": "lock", "flock": "lock",
    "EnterCriticalSection": "lock",
    # filesystem precondition checks (the CHECK half of TOCTOU, C2a)
    "access": "path_check", "faccessat": "path_check", "eaccess": "path_check",
    "euidaccess": "path_check", "stat": "path_check", "lstat": "path_check",
    "fstatat": "path_check", "newfstatat": "path_check",
    # constant-time comparisons (the SAFE side of the side-channel story, C3)
    "CRYPTO_memcmp": "ct_compare", "timingsafe_bcmp": "ct_compare",
    "timingsafe_memcmp": "ct_compare", "sodium_memcmp": "ct_compare",
    # privilege management
    "setuid": "privilege", "setgid": "privilege", "seteuid": "privilege",
    "setegid": "privilege", "setresuid": "privilege", "setresgid": "privilege",
    "setreuid": "privilege", "setgroups": "privilege", "cap_set_proc": "privilege",
}

# authz/authn recognized by function NAME — app-specific, below the library dictionary's reach
# (like stripped-binary signature recovery for sinks, §6.3). Conservative on purpose:
# OVER-recognizing a guard hides a bug (the dangerous direction for a VR tool), so these stay
# specific and the resulting guard carries bias=over_approx (the name match may misidentify).
_AUTHZ_NAME = re.compile(
    r"(authenticat|authoriz|check_?auth|require_?(auth|login|perm)|"
    r"access_?control|permission_?check|check_?permission|"
    r"verify_?(token|auth|cred|password|session)|"
    r"is_?(admin|authorized|authenticated|logged_?in)|priv(ilege)?_?check)",
    re.IGNORECASE)


def guard_kind(api: str) -> str | None:
    """Guard kind for a known check API, or None."""
    return GUARDS.get(api)


def is_authz_name(name: str | None) -> bool:
    """A function name that reads as an authn/authz check (heuristic, over_approx)."""
    return bool(name) and bool(_AUTHZ_NAME.search(name))


def sink_args(api: str) -> list[ArgOfInterest] | None:
    return SINKS.get(api)


def dest_arg(api: str) -> int | None:
    """1-based index of a copy sink's write-destination arg, or None if not a copy sink."""
    return DEST_ARG.get(api)


def min_dest(api: str) -> int | None:
    """Minimum destination-buffer size an output-buffer sink may write, or None."""
    return MIN_DEST.get(api)


def source_category(api: str) -> str | None:
    return SOURCES.get(api)


def is_dangerous(api: str) -> bool:
    return api in SINKS
