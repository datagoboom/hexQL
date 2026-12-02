"""Real `pcode_slice` T2 provider — Ghidra high-p-code varnode backtracking (DESIGN_V2 §6).

Answers, for a sink's argument of interest, the value fields the mock faked:
  - const / value   : is the arg an immediate, and what is it
  - origin          : const | param | global | retval | stack | unknown
  - tainted (tri)   : untainted (constant-derived) | tainted (reaches a source API) |
                      undetermined (local slice can't decide) — bias = under_approx

Intraprocedural only (the in-spine rung): the backward slice walks def-use within the one
decompiled function. Cross-procedure taint is the angr `taint_vex` escalation (§8.5).

Kept behind the slicer interface (vr/slicer.py). All Ghidra API use is confined here and
wrapped so any failure degrades to `undetermined` rather than breaking a query. The decompiled
program is held warm in the API process and reused across queries (per-session memo).
"""

from __future__ import annotations

import os
import sys

from binocular.vr.dictionary import SOURCES

_DEBUG = os.environ.get("BINOCULAR_SLICE_DEBUG") == "1"


def _dbg(*a):
    if _DEBUG:
        print("[slice]", *a, file=sys.stderr, flush=True)

_SOURCE_NAMES = set(SOURCES)

# warm cache: binary_path -> {"prog","di","hf":{func_addr: HighFunction}}
_WARM: dict[str, dict] = {}


def _undet(reason: str = "") -> dict:
    if reason:
        _dbg("undetermined:", reason)
    return {"const": False, "value": None, "origin": "unknown", "tainted": "undetermined",
            "method": "pcode_slice", "confidence": "low", "bias": "under_approx"}


def _warm(path: str) -> dict | None:
    w = _WARM.get(path)
    if w is not None:
        return w
    try:
        import pyghidra
        pyghidra.start()
        cm = pyghidra.open_program(path, analyze=True)
        flat = cm.__enter__()                 # held open for the process lifetime (warm)
        prog = flat.getCurrentProgram()
        from ghidra.app.decompiler import DecompInterface  # type: ignore
        di = DecompInterface()
        di.openProgram(prog)
        w = {"cm": cm, "prog": prog, "di": di, "hf": {}}
        _WARM[path] = w
        return w
    except Exception:
        return None


class GhidraPcodeSlicer:
    method = "pcode_slice"

    def __init__(self, binary_path: str):
        self.path = binary_path

    def slice_arg(self, sink: dict, n: int) -> dict:
        try:
            return self._slice(sink, n)
        except Exception as e:
            return _undet('exc:'+type(e).__name__)

    def _slice(self, sink: dict, n: int) -> dict:
        # _warm() boots the JVM (pyghidra.start) — must run BEFORE importing ghidra.* packages
        w = _warm(self.path)
        if w is None or sink.get("function") is None or sink.get("site") is None:
            return _undet("nowarm" if w is None else "nofn_site")

        from ghidra.program.model.pcode import PcodeOp  # type: ignore
        from ghidra.util.task import TaskMonitor  # type: ignore

        prog, di = w["prog"], w["di"]
        space = prog.getAddressFactory().getDefaultAddressSpace()

        fn = prog.getFunctionManager().getFunctionContaining(space.getAddress(sink["function"]))
        if fn is None:
            return _undet("no_containing_fn")
        key = int(fn.getEntryPoint().getOffset())
        hf = w["hf"].get(key, "miss")
        if hf == "miss":
            res = di.decompileFunction(fn, 60, TaskMonitor.DUMMY)
            hf = res.getHighFunction() if res and res.decompileCompleted() else None
            w["hf"][key] = hf
        if hf is None:
            return _undet("decompile_failed")

        # match the CALL op by its sequence-number target == site (getPcodeOps(addr) can miss)
        site = sink["site"]
        callop = None
        ops = hf.getPcodeOps()
        ncall = 0
        while ops.hasNext():
            op = ops.next()
            if op.getOpcode() in (PcodeOp.CALL, PcodeOp.CALLIND):
                ncall += 1
                if int(op.getSeqnum().getTarget().getOffset()) == site:
                    callop = op
                    break
        if callop is None:
            return _undet("no_callop_at_site_of%d" % ncall)
        if callop.getNumInputs() <= n:
            return _undet("ninputs%d_need%d" % (callop.getNumInputs(), n))

        argvn = callop.getInput(n)
        const, val, origin = _classify(argvn, PcodeOp, 0)
        if const:
            tainted = "untainted"
            conf = "high"
        else:
            tainted = _taint(argvn, prog, PcodeOp, set(), 0)
            conf = "med"
        guarded = _guarded(argvn, hf, PcodeOp, site)
        return {"const": const, "value": val, "origin": origin, "tainted": tainted,
                "guarded": guarded,
                "method": "pcode_slice", "confidence": conf, "bias": "under_approx"}


# comparison opcodes that constitute a bounds check
def _cmp_opcodes(PcodeOp):
    return {PcodeOp.INT_LESS, PcodeOp.INT_SLESS, PcodeOp.INT_LESSEQUAL,
            PcodeOp.INT_SLESSEQUAL, PcodeOp.INT_EQUAL, PcodeOp.INT_NOTEQUAL}


def _ancestors(vn, PcodeOp, seen, depth):
    """Varnode ids the arg (transitively) depends on — the backward slice set."""
    if vn is None or depth > 64:
        return
    k = vn.getUniqueId() if hasattr(vn, "getUniqueId") else id(vn)
    if k in seen:
        return
    seen.add(k)
    d = vn.getDef()
    if d is not None:
        for i in range(d.getNumInputs()):
            _ancestors(d.getInput(i), PcodeOp, seen, depth + 1)


def _guarded(argvn, hf, PcodeOp, site) -> bool:
    """Inline bounds check (§6.5): a compare-against-constant on a value the arg depends on,
    feeding a CBRANCH that occurs before the sink. Conservative proxy for domination (the
    guard lexically precedes the call), so e.g. `if (len < 0x400) memcpy(..., len)` is caught.
    """
    try:
        argset: set = set()
        _ancestors(argvn, PcodeOp, argset, 0)
        cmps = _cmp_opcodes(PcodeOp)
        ops = hf.getPcodeOps()
        while ops.hasNext():
            op = ops.next()
            if op.getOpcode() != PcodeOp.CBRANCH:
                continue
            if int(op.getSeqnum().getTarget().getOffset()) > site:
                continue                     # guard must precede the sink
            cond = op.getInput(1)
            cdef = cond.getDef() if cond is not None else None
            if cdef is None or cdef.getOpcode() not in cmps:
                continue
            ins = [cdef.getInput(i) for i in range(cdef.getNumInputs())]
            has_const = any(v is not None and v.isConstant() for v in ins)
            touches_arg = False
            for v in ins:
                s: set = set()
                _ancestors(v, PcodeOp, s, 0)
                if s & argset:
                    touches_arg = True
                    break
            if has_const and touches_arg:
                return True
        return False
    except Exception:
        return False


def _classify(vn, PcodeOp, depth):
    if vn is None or depth > 64:
        return False, None, "unknown"
    if vn.isConstant():
        return True, int(vn.getOffset()), "const"
    d = vn.getDef()
    if d is not None:
        oc = d.getOpcode()
        if oc in (PcodeOp.COPY, PcodeOp.CAST):
            return _classify(d.getInput(0), PcodeOp, depth + 1)
        if oc == PcodeOp.LOAD:
            return False, None, "global"
        if oc in (PcodeOp.CALL, PcodeOp.CALLIND):
            return False, None, "retval"
        if oc in (PcodeOp.PTRSUB, PcodeOp.PTRADD, PcodeOp.INT_ADD):
            return False, None, "stack"
        return False, None, "unknown"
    # no defining op: an input (parameter / global / stack slot)
    try:
        hv = vn.getHigh()
        hname = hv.getClass().getSimpleName() if hv is not None else ""
    except Exception:
        hname = ""
    if "Param" in hname:
        return False, None, "param"
    if "Global" in hname or vn.isAddress():
        return False, None, "global"
    return False, None, "stack"


def _callee_name(callop, prog, PcodeOp):
    try:
        tgt = callop.getInput(0)
        if tgt is None or not tgt.isAddress():
            return None
        f = prog.getFunctionManager().getFunctionAt(tgt.getAddress())
        if f is None:
            return None
        if f.isThunk():
            tf = f.getThunkedFunction(True)
            return tf.getName() if tf else f.getName()
        return f.getName()
    except Exception:
        return None


def _taint(vn, prog, PcodeOp, seen, depth):
    """Backward def-use slice: tainted if it reaches a source-API call output."""
    if vn is None or depth > 64:
        return "undetermined"
    k = vn.getUniqueId() if hasattr(vn, "getUniqueId") else id(vn)
    if k in seen:
        return "undetermined"
    seen.add(k)
    if vn.isConstant():
        return "untainted"
    d = vn.getDef()
    if d is None:
        return "undetermined"                 # param/global/stack input — unknown locally
    oc = d.getOpcode()
    if oc in (PcodeOp.CALL, PcodeOp.CALLIND):
        return "tainted" if _callee_name(d, prog, PcodeOp) in _SOURCE_NAMES else "undetermined"
    results = [_taint(d.getInput(i), prog, PcodeOp, seen, depth + 1)
               for i in range(d.getNumInputs())]
    if "tainted" in results:
        return "tainted"
    if results and all(r == "untainted" for r in results):
        return "untainted"
    return "undetermined"
