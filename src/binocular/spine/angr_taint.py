"""Real `taint_vex` escalation — interprocedural taint via angr (DESIGN_V2 §3, §8.5).

The gated escalation: resolves taint that intraprocedural `pcode_slice` leaves
`undetermined` (e.g. a source value passed through a call and a buffer into a sink).

Mechanism (per-sink, bounded — never whole-binary): hook the dictionary's source APIs so
they return *symbolic (tainted)* data, symbolically execute to the sink site, and check
whether the argument of interest is tainted — scalar args by the register value, pointer
args (command/src/fmt) by the memory they point to (strcpy et al. propagate the taint).
bias = over_approx (recall over precision — §8.5), so a tainted verdict still invites a read.

Address model: assumes the Ghidra site address equals the angr address (true for non-PIE;
a PIE binary needs rebasing by `main_object.mapped_base` — a TODO). Any failure (no path
found, timeout, error) degrades to `undetermined`. Confined here behind the slicer interface.
"""

from __future__ import annotations

import os
import sys

from binocular.vr.dictionary import SOURCES

_DEBUG = os.environ.get("BINOCULAR_SLICE_DEBUG") == "1"
# SysV x86-64 integer arg registers (arg1..arg6)
_ARG_REGS = ["rdi", "rsi", "rdx", "rcx", "r8", "r9"]
# meanings whose arg is a pointer-to-data (taint lives in the pointed-to bytes)
_PTR_MEANINGS = {"command", "src", "fmt", "dest", "path"}

_PROJECTS: dict[str, object] = {}


def _dbg(*a):
    if _DEBUG:
        print("[taint_vex]", *a, file=sys.stderr, flush=True)


def _undet(reason: str = "") -> dict:
    if reason:
        _dbg("undetermined:", reason)
    return {"const": False, "value": None, "origin": "unknown", "tainted": "undetermined",
            "method": "taint_vex", "confidence": "med", "bias": "over_approx"}


def _project(path: str):
    proj = _PROJECTS.get(path)
    if proj is not None:
        return proj
    import angr  # heavy import, deferred

    proj = angr.Project(path, auto_load_libs=False)
    _hook_sources(proj, angr)
    _PROJECTS[path] = proj
    return proj


def _hook_sources(proj, angr):
    """Hook each source API so it returns a symbolic (tainted) buffer / value."""
    class TaintSource(angr.SimProcedure):
        def run(self, *args):  # noqa: D401
            try:
                buf = self.state.heap.allocate(0x100)
                sym = self.state.solver.BVS("TAINT_src", 0x100 * 8)
                self.state.memory.store(buf, sym)
                return buf
            except Exception:
                return self.state.solver.BVS("TAINT_src", self.state.arch.bits)

    for name in SOURCES:
        try:
            if proj.loader.find_symbol(name) is not None:
                proj.hook_symbol(name, TaintSource())
        except Exception:
            pass


def _tainted(ast) -> bool:
    try:
        return any(str(v).startswith("TAINT_") for v in ast.variables)
    except Exception:
        return False


class AngrTaintVex:
    method = "taint_vex"

    def __init__(self, binary_path: str, ghidra_base: int = 0):
        self.path = binary_path
        self.ghidra_base = ghidra_base

    def slice_arg(self, sink: dict, n: int) -> dict:
        try:
            return self._run(sink, n)
        except Exception as e:
            return _undet("exc:" + type(e).__name__)

    def _run(self, sink: dict, n: int) -> dict:
        site = sink.get("site")
        if site is None or n < 1 or n > len(_ARG_REGS):
            return _undet("badargs")
        proj = _project(self.path)
        # rebase the Ghidra site address into angr's address space (PIE: bases differ)
        angr_base = proj.loader.main_object.mapped_base
        site = site - self.ghidra_base + angr_base

        state = proj.factory.full_init_state()
        simgr = proj.factory.simulation_manager(state)
        # bounded exploration toward the sink site (n caps total steps — per-sink, not whole-binary)
        simgr.explore(find=site, num_find=1, n=1000)
        if not simgr.stashes.get("found"):
            return _undet("no_path_to_site")

        st = simgr.found[0]
        reg = _ARG_REGS[n - 1]
        argval = getattr(st.regs, reg)

        meaning = (sink.get("subtype") or "").lower()
        if meaning in _PTR_MEANINGS:
            # taint lives in the pointed-to bytes (e.g. system(buf) after strcpy)
            try:
                data = st.memory.load(argval, 32)
            except Exception:
                return _undet("mem_load")
            tainted = _tainted(data)
        else:
            tainted = _tainted(argval)   # scalar arg (e.g. memcpy size)

        return {
            "const": False, "value": None,
            "origin": "param" if tainted else "unknown",
            "tainted": "tainted" if tainted else "untainted",
            "method": "taint_vex", "confidence": "med", "bias": "over_approx",
        }
