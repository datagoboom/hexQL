"""Function-ID database (FID) — the no-symboled-sibling rung of stripped-sink recovery (DESIGN §8).

A reusable, in-house FunctionID: accumulate ``{exact-byte-hash -> name}`` from one or more
*symboled* reference binaries, then recover names on a stripped target by matching each function's
bytes against the database. Where single-reference name transfer (recover.py) needs the one
matching sibling, a FID database **persists and accumulates** across many references (several
glibc / msvcrt / openssl builds), so a standalone stripped binary with no specific sibling still
gets its library functions named — and thus its sinks/guards back.

Exact un-normalized byte hash only: a hit means byte-identical code, so a recovered name can never
fabricate a false sink (high precision). Structural/fuzzy fingerprints (robust to recompilation)
are a later rung. Built on the existing byte reader + hashing — no Ghidra FunctionID subsystem and
no proprietary dependency, per the build-over-borrow stance.
"""

from __future__ import annotations

from hexql.vr.diff import _load_sigs
from hexql.vr.recover import _is_default


def build_sigdb(store, ref_shas: list[str]) -> dict[str, str]:
    """Build/accumulate a {exact_byte_hash: name} database from symboled reference binaries.
    First real name for a given hash wins (stable); later references only add new hashes."""
    db: dict[str, str] = {}
    for sha in ref_shas:
        for f in _load_sigs(store, sha).values():
            if f.raw_exact and f.name and not _is_default(f.name):
                db.setdefault(f.raw_exact, f.name)
    return db


def recover_from_fid(store, target_sha: str, db: dict[str, str]) -> dict[int, dict]:
    """Recover names on `target_sha`: for each default-named function, look its exact byte hash
    up in the database. Returns {target_addr: {name, method}} — same shape as recover.recover_names
    so the Context applies them identically."""
    recovered: dict[int, dict] = {}
    for a, f in _load_sigs(store, target_sha).items():
        if f.raw_exact and _is_default(f.name):
            nm = db.get(f.raw_exact)
            if nm:
                recovered[a] = {"name": nm, "method": "fid_exact"}
    return recovered
