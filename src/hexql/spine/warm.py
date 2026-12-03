"""Warm Ghidra program cache — one analyzed program per binary, per process.

Opening+analyzing a program is the expensive step (minutes). Both the T2 slicer and the
read-back renderer need the SAME analyzed program, so it is cached here, opened once and
held for the process lifetime (the context manager is entered and never exited). A slice
warms it; subsequent reads ride for free, and vice versa.

The API runs analysis in isolated worker subprocesses, but query/read run in the service
process — so the warm program lives there: the first read of a binary pays the analysis,
every later read is instant.
"""

from __future__ import annotations

# binary_path -> {"cm","prog","di","hf":{func_addr: HighFunction}}
_WARM: dict[str, dict] = {}


def peek(path: str) -> dict | None:
    """The warm entry for `path` if one already exists — never opens one."""
    return _WARM.get(path)


def warm_program(path: str) -> dict | None:
    """The analyzed program for `path`, opening+analyzing+caching it on first use."""
    w = _WARM.get(path)
    if w is not None:
        return w
    try:
        import pyghidra
        pyghidra.start()
        cm = pyghidra.open_program(path, analyze=True)
        flat = cm.__enter__()                 # held open for the process lifetime (warm)
        w = {"cm": cm, "flat": flat, "prog": flat.getCurrentProgram(), "di": None, "hf": {}}
        _WARM[path] = w
        return w
    except Exception:
        return None


def decompiler(w: dict):
    """The warm program's DecompInterface, opened lazily and kept on the entry."""
    if w.get("di") is None:
        from ghidra.app.decompiler import DecompInterface  # type: ignore
        di = DecompInterface()
        di.openProgram(w["prog"])
        w["di"] = di
    return w["di"]
