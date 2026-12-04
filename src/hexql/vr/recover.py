"""Name recovery by cross-binary transfer (DESIGN §8 P6 — stripped-sink recovery).

The pragmatic path to sink/guard recovery on a stripped binary: given a *symboled reference*
(a debug build, an un-stripped release, or the same binary before `strip`), match the two and
transfer the reference's function names onto the stripped target's default-named (FUN_*)
functions. Because sinks/guards/`is_handler` all resolve in NAME space, recovered names make
them reappear — a strcpy call that was an anonymous internal function becomes a MEM_COPY sink.

Stripping removes `.symtab`, not the code bytes, so a stripped binary is byte-identical to its
symboled sibling → `byte_exact` matches nearly everything. We transfer only from the
high-precision rungs (`byte_exact`, `cfg_hash`) so a wrong match can't invent a false sink;
`callgraph`/`fuzzy` are excluded by default. This complements true FID (library recognition
from a signature DB, a later rung) for the case where no symboled sibling exists.
"""

from __future__ import annotations

from hexql.vr.diff import get_diff

# only the precise rungs may rename — a wrong name would fabricate a sink (the bad direction)
_TRUSTED = ("byte_exact", "cfg_hash")


def _is_default(name: str | None) -> bool:
    return not name or name.startswith("FUN_") or name.startswith("thunk_FUN")


def recover_names(store, target_sha: str, ref_sha: str) -> dict[int, dict]:
    """Map target function addr -> {name, method} for names transferable from the reference.
    Reuses the cached pairwise diff (reference as base, target as target)."""
    diff = get_diff(store, ref_sha, target_sha)        # base=ref, target=stripped
    recovered: dict[int, dict] = {}
    for d in diff.get("deltas", []):
        if d["change_kind"] not in ("identical", "modified"):
            continue
        if d["match_method"] not in _TRUSTED:
            continue
        rname, tname, ta = d.get("base_name"), d.get("name"), d.get("target_addr")
        if ta is not None and rname and not _is_default(rname) and _is_default(tname):
            recovered[ta] = {"name": rname, "method": d["match_method"]}
    return recovered
