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

from hexql.vr.dictionary import SOURCES

_DEBUG = os.environ.get("HEXQL_SLICE_DEBUG") == "1"


def _dbg(*a):
    if _DEBUG:
        print("[slice]", *a, file=sys.stderr, flush=True)

_SOURCE_NAMES = set(SOURCES)

def _undet(reason: str = "") -> dict:
    if reason:
        _dbg("undetermined:", reason)
    return {"const": False, "value": None, "origin": "unknown", "tainted": "undetermined",
            "method": "pcode_slice", "confidence": "low", "bias": "under_approx"}


def _warm(path: str) -> dict | None:
    """The shared warm program (hexql.spine.warm), with the decompiler eager (as the
    slicer always needs it). Read-back reuses the same cached program."""
    from hexql.spine import warm
    w = warm.warm_program(path)
    if w is not None and w.get("di") is None:
        warm.decompiler(w)                    # boot the decompiler now — the slicer needs it
    return w


class GhidraPcodeSlicer:
    method = "pcode_slice"

    def __init__(self, binary_path: str):
        self.path = binary_path

    def slice_arg(self, sink: dict, n: int, taint: bool = True) -> dict:
        try:
            return self._slice(sink, n, taint)
        except Exception as e:
            return _undet('exc:'+type(e).__name__)

    def _slice(self, sink: dict, n: int, taint: bool = True) -> dict:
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
        elif taint:
            tainted = _taint(argvn, prog, PcodeOp, set(), 0)   # the one deep/expensive pass
            conf = "med"
        else:
            # light (structural) slice: the cheap facts (size_arith / dest / value) WITHOUT the
            # backward-taint recursion — so every size-bearing sink can be examined, not just top-K.
            tainted = "undetermined"
            conf = "med"
        guarded = _guarded(argvn, hf, PcodeOp, site)
        res = {"const": const, "value": val, "origin": origin, "tainted": tainted,
               "guarded": guarded, "t2_resolved": True,
               "method": "pcode_slice", "confidence": conf, "bias": "under_approx"}
        res.update(_size_arith_fact(sink, argvn, PcodeOp))
        res.update(self._dest_fact(sink, callop, hf, PcodeOp, site, const, val))
        res.update(_lifetime_fact(sink, callop, hf, prog, PcodeOp, site))
        return res

    def _dest_fact(self, sink, callop, hf, PcodeOp, site, len_const, len_val) -> dict:
        """Destination-buffer fact for a copy / output-buffer sink (DESIGN_V2 §6.6). Resolves
        the write-destination to a fixed-size stack buffer and states whether the write PROVABLY
        fits, plus WHAT bounds the length (the provenance that distinguishes a safe constant
        bound from the lite-http-server `size_line[129]` bug, whose bound was a config field):

          dest_kind  : stack | heap | global | param | unknown
          dest_size  : N bytes, if a fixed-size stack/array destination; else None
          len_bound  : const | field | global | param | call | stack | none | unknown — what the
                       copy length is compared against on a guard before the sink. `field` (a
                       struct-member load, e.g. rq->max_chunk_line_size) is the risky case: a
                       variable, possibly config-settable, cap on a copy into a fixed buffer.
          dest_fits  : True | False | None  (None = can't decide; agent must)
          stack_oob_risk : fixed-size stack destination whose fit is NOT proven.

        Mechanical and intraprocedural; the judgment (can the variable bound exceed N?) is the
        agent's. Absent for non-copy sinks."""
        from hexql.vr.dictionary import dest_arg, min_dest
        try:
            api = sink.get("api") or ""
            da = dest_arg(api)
            if da is None or da >= callop.getNumInputs():
                return {}
            kind, size = _dest_buffer(callop.getInput(da), hf, PcodeOp)
            need = min_dest(api)                      # output-buffer APIs (realpath): hard minimum
            bound = _len_bound(callop.getInput(sink.get("arg_of_interest") or 1),
                               hf, PcodeOp, site) if need is None else {"kind": "none"}
            fits = None
            if kind == "stack" and size is not None:
                if need is not None:
                    fits = (size >= need)             # realpath-class: dest must be >= PATH_MAX
                elif len_const and len_val is not None:
                    fits = (len_val <= size)          # constant length that fits
                elif bound.get("kind") == "const" and bound.get("value") is not None:
                    fits = (bound["value"] <= size)   # length capped by a constant that fits
                elif sink.get("unbounded"):
                    fits = False                      # strcpy/strcat/gets: no length bound
                else:
                    fits = None                       # variable / field-bounded — undecidable
            risk = (kind == "stack" and size is not None and fits is not True)
            return {"dest_kind": kind, "dest_size": size, "dest_fits": fits,
                    "len_bound": bound.get("kind", "unknown"), "stack_oob_risk": risk}
        except Exception:
            return {}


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


def _slot_extent(off, hf, PcodeOp):
    """Physical bytes reserved for the stack slot at `off`: the gap to the next stack symbol
    above it. The compiler coalesces non-overlapping locals into one slot sized for the LARGEST,
    but Ghidra may name it with a smaller sibling's type (index_path[PATH_MAX] rendered as
    head[512]). Using the gap recovers the true size and avoids that aliasing false positive.
    Returns None if it can't be computed; never used to LOWER a size."""
    try:
        offs = []
        syms = hf.getLocalSymbolMap().getSymbols()
        while syms.hasNext():
            st = syms.next().getStorage()
            if st is not None and st.isStackStorage():
                offs.append(int(st.getStackOffset()))
        nxt = min((o for o in offs if o > off), default=None)
        if nxt is None:
            return None
        gap = nxt - off
        return gap if 0 < gap <= (1 << 20) else None     # sane cap; ignore garbage
    except Exception:
        return None


def _symbol_array_size(vn, hf, PcodeOp):
    """If the destination varnode is bound to a stack-stored symbol (the decompiler usually
    associates `&buf` with the array symbol itself), return its size in bytes — the larger of
    the DataType length and the physical slot extent (guards against slot-aliasing)."""
    try:
        hv = vn.getHigh()
        sym = hv.getSymbol() if hv is not None else None
        if sym is None:
            return None
        st = sym.getStorage()
        if st is None or not st.isStackStorage():
            return None
        dt = sym.getDataType()
        # A pointer local holds an ADDRESS (e.g. a walloc/malloc result): the copy writes to *p —
        # on the heap — not into the 8-byte pointer slot. Treating its slot as an 8-byte stack
        # buffer is a false stack_oob_risk; fall through so the def-based path classifies it
        # (CALL -> heap). Only a real array/struct buffer on the stack is a fixed destination.
        try:
            from ghidra.program.model.data import Pointer  # type: ignore
            if isinstance(dt, Pointer):
                return None
        except Exception:
            pass
        length = int(dt.getLength()) if dt is not None and dt.getLength() else 0
        extent = _slot_extent(int(st.getStackOffset()), hf, PcodeOp) or 0
        size = max(length, extent)
        return size if size > 0 else None
    except Exception:
        return None


def _stack_symbol_size(defop, hf, PcodeOp):
    """Best-effort: a `&local` is PTRSUB/PTRADD(frame, const). Match that const offset to a
    stack symbol in the local symbol map and return its DataType length."""
    try:
        if defop.getNumInputs() < 2:
            return None
        off_vn = defop.getInput(1)
        if off_vn is None or not off_vn.isConstant():
            return None
        off = int(off_vn.getOffset())
        if off >= 0x8000000000000000:
            off -= 0x10000000000000000          # to signed
        lsm = hf.getLocalSymbolMap()
        syms = lsm.getSymbols()
        while syms.hasNext():
            s = syms.next()
            st = s.getStorage()
            if st is not None and st.isStackStorage() and st.getStackOffset() in (off, -off):
                dt = s.getDataType()
                length = dt.getLength() if dt is not None else None
                return int(length) if length and length > 0 else None
        return None
    except Exception:
        return None


def _dest_buffer(destvn, hf, PcodeOp, depth=0):
    """Resolve a copy's write-destination varnode to (kind, size). Mechanical, intraprocedural.
    ('stack', N) is a fixed-size stack buffer of N bytes; heap/global/param carry no static
    size (None); unknown when the slice can't tell."""
    try:
        if destvn is None or depth > 32:
            return "unknown", None
        sz = _symbol_array_size(destvn, hf, PcodeOp)   # 1) symbol the decompiler already bound
        if sz is not None:
            return "stack", sz
        d = destvn.getDef()
        if d is not None:
            oc = d.getOpcode()
            if oc in (PcodeOp.COPY, PcodeOp.CAST):
                return _dest_buffer(d.getInput(0), hf, PcodeOp, depth + 1)
            if oc == PcodeOp.PTRSUB:                       # 2) &local (frame-relative) -> stack
                return "stack", _stack_symbol_size(d, hf, PcodeOp)
            if oc in (PcodeOp.PTRADD, PcodeOp.INT_ADD):   # base + index: size iff base is a
                sz = _stack_symbol_size(d, hf, PcodeOp)   #   sized stack symbol; else classify
                if sz is not None:                        #   by the base pointer's own origin
                    return "stack", sz                    #   (`rq->body + off` is heap, not stack)
                return _dest_buffer(d.getInput(0), hf, PcodeOp, depth + 1)
            if oc in (PcodeOp.CALL, PcodeOp.CALLIND):
                return "heap", None                       # malloc/strdup/... result
            if oc == PcodeOp.LOAD:
                return "global", None                     # deref of a stored pointer (struct field)
        _, _, origin = _classify(destvn, PcodeOp, 0)
        return (origin if origin in ("stack", "global", "param") else "unknown"), None
    except Exception:
        return "unknown", None


def _ineq_opcodes(PcodeOp):
    """Only inequality compares bound a length. Equality (== 0 emptiness, != sentinel) does
    NOT — mistaking `line_len == 0` for the bound is what hid the size_line[129] overflow."""
    return {PcodeOp.INT_LESS, PcodeOp.INT_SLESS,
            PcodeOp.INT_LESSEQUAL, PcodeOp.INT_SLESSEQUAL}


def _value_chain(vn, PcodeOp):
    """Varnode ids equal to `vn` up to COPY/CAST — the same runtime value, not a derivation."""
    out, cur, d = set(), vn, 0
    while cur is not None and d < 32:
        k = cur.getUniqueId() if hasattr(cur, "getUniqueId") else id(cur)
        if k in out:
            break
        out.add(k)
        de = cur.getDef()
        if de is not None and de.getOpcode() in (PcodeOp.COPY, PcodeOp.CAST):
            cur, d = de.getInput(0), d + 1
        else:
            break
    return out


def _is_same_value(a, b, PcodeOp):
    """True iff a and b are the same value (identity up to copies) — NOT merely sharing inputs.
    A length bound compares the length itself, so this avoids the ancestor-sharing leak where
    `(raw_len - chunk_pos) < 2` looks like a bound on a length derived from the same bases."""
    return bool(_value_chain(a, PcodeOp) & _value_chain(b, PcodeOp))


def _collect_ineq(vn, ineq, PcodeOp, out, depth):
    """Gather inequality compare ops reachable through boolean combinators from a branch
    condition — so a compound guard `len == 0 || len > cap` yields the `len > cap` compare
    rather than just the top-level BOOL_OR."""
    if vn is None or depth > 16:
        return
    d = vn.getDef()
    if d is None:
        return
    oc = d.getOpcode()
    if oc in ineq:
        out.append(d)
        return
    if oc in (PcodeOp.BOOL_OR, PcodeOp.BOOL_AND, PcodeOp.BOOL_NEGATE,
              PcodeOp.INT_EQUAL, PcodeOp.INT_NOTEQUAL, PcodeOp.COPY, PcodeOp.CAST):
        for i in range(d.getNumInputs()):
            _collect_ineq(d.getInput(i), ineq, PcodeOp, out, depth + 1)


def _len_bound(argvn, hf, PcodeOp, site) -> dict:
    """Classify what the copy length is bounded by, across ALL inequality guards before the
    sink that touch the length (recursing through compound conditions). A VARIABLE bound
    (field/global/param) wins over a constant one, because a variable cap — e.g. the
    config-settable rq->max_chunk_line_size — is the risky case; only when every bound is
    constant do we report the tightest constant (for the fits check)."""
    try:
        ineq = _ineq_opcodes(PcodeOp)
        var_kind = None                               # a non-constant bound, if any
        const_min = None                              # tightest constant upper bound
        ops = hf.getPcodeOps()
        while ops.hasNext():
            op = ops.next()
            if op.getOpcode() != PcodeOp.CBRANCH:
                continue
            if int(op.getSeqnum().getTarget().getOffset()) > site:
                continue
            cmps: list = []
            _collect_ineq(op.getInput(1), ineq, PcodeOp, cmps, 0)
            for cdef in cmps:
                ins = [cdef.getInput(i) for i in range(cdef.getNumInputs())]
                other, touches = None, False
                for v in ins:
                    if _is_same_value(v, argvn, PcodeOp):   # the length value itself
                        touches = True
                    else:
                        other = v
                if not touches or other is None:
                    continue
                if other.isConstant():
                    cv = int(other.getOffset())
                    const_min = cv if const_min is None else min(const_min, cv)
                else:
                    od = other.getDef()
                    if od is not None and od.getOpcode() == PcodeOp.LOAD:
                        var_kind = "field"            # struct-member / memory cap
                    else:
                        _, _, origin = _classify(other, PcodeOp, 0)
                        var_kind = origin if origin in ("global", "param", "stack") else "field"
        if var_kind is not None:
            return {"kind": var_kind}
        if const_min is not None:
            return {"kind": "const", "value": const_min}
        return {"kind": "none"}
    except Exception:
        return {"kind": "unknown"}


def _size_arith_fact(sink, argvn, PcodeOp) -> dict:
    """Integer-overflow-in-size primitive (§6.7): flag when a size/length arg is an arithmetic
    expression (mul/add/shift) with a non-constant operand, so the product/sum can wrap. The
    tool states the shape; the agent judges whether the operands can actually reach overflow.
    Only for size-bearing args (MEM_ALLOC/MEM_COPY)."""
    try:
        if sink.get("category") not in ("MEM_ALLOC", "MEM_COPY"):
            return {}
        if (sink.get("subtype") or "") not in ("size",):
            return {}
        d = argvn.getDef() if argvn is not None else None
        # Peel copies/casts first: a non-constant add reached through a size_t CAST of pointer
        # arithmetic — size = (size_t)(a + b) — must still read as `add`, not be silently missed
        # at the cast (the examined-negative the faithfulness audit flagged). Mirrors _len_bound.
        depth = 0
        while d is not None and d.getOpcode() in (PcodeOp.COPY, PcodeOp.CAST) and depth < 16:
            d = d.getInput(0).getDef()
            depth += 1
        if d is None:
            return {"size_arith": None, "int_overflow_risk": False}
        oc = d.getOpcode()
        kind = {PcodeOp.INT_MULT: "mul", PcodeOp.INT_ADD: "add",
                PcodeOp.INT_LEFT: "shl"}.get(oc)
        if kind is None:
            return {"size_arith": None, "int_overflow_risk": False}
        nnonconst = sum(1 for i in range(d.getNumInputs()) if not d.getInput(i).isConstant())
        # mul/shift of a variable can wrap; a plain `+ const` (the ubiquitous strlen(x)+1 for a
        # NUL) cannot usefully overflow, so an ADD is only risky when BOTH operands are variable.
        risk = (nnonconst >= 1) if kind in ("mul", "shl") else (nnonconst >= 2)
        return {"size_arith": kind, "int_overflow_risk": bool(risk)}
    except Exception:
        return {}


_FREE_NAMES = {"free", "cfree", "g_free", "kfree"}


def _lifetime_fact(sink, callop, hf, prog, PcodeOp, site) -> dict:
    """UAF / double-free primitive (§6.8) for MEM_FREE sinks. Intraprocedural, over-approx:
    after this free(p), in program order, is the same pointer VARIABLE used (passed/dereferenced)
    or freed again before it is reassigned? Reports the candidate shape; the agent judges
    reachability and aliasing — cross-procedure and field-alias UAF stay the agent's call.

      freed_origin     : param | global | retval | stack | const | unknown
      use_after_free   : a later use of the freed variable with no intervening reassignment
      double_free      : a later free() of the same variable before reassignment

    Matches the freed value by its decompiled HighVariable (so `p` and its copies are one
    variable); a redefinition (incl. `p = NULL`) before any use clears the danger."""
    try:
        if sink.get("category") != "MEM_FREE":
            return {}
        freed = callop.getInput(1) if callop.getNumInputs() > 1 else None
        if freed is None:
            return {}
        _, _, origin = _classify(freed, PcodeOp, 0)
        hv = freed.getHigh()
        sym = hv.getSymbol() if hv is not None else None
        # Lifetime tracking is sound only for a freed value held in a NAMED local/param: there
        # HighVariable identity is the variable. A field deref (free(obj->p)) or global is a
        # LOAD whose field-precise identity we don't track, so uses of SIBLING fields alias it
        # (free(queue.fds) then queue.count looked like UAF). Report origin; leave uaf/dbl to
        # the agent for those — under-approximate, but no struct-field false positives.
        fdef = freed.getDef()
        reliable = (hv is not None and origin not in ("global", "unknown")
                    and not (fdef is not None and fdef.getOpcode() == PcodeOp.LOAD))
        if not reliable:
            return {"freed_origin": origin, "use_after_free": False, "double_free": False}

        def same(v):
            if v is None:
                return False
            h = v.getHigh()
            if h is None:
                return False
            if h == hv:
                return True
            s = h.getSymbol()
            return sym is not None and s is not None and s == sym

        def classify(op):
            """(kind) for the freed var at this op: 'redef' (reassigned -> safe), 'free'
            (freed again), 'use' (read/passed), or None. A redef that also uses (p = f(p))
            counts as a use first."""
            used = any(same(op.getInput(i)) for i in range(op.getNumInputs()))
            is_def = same(op.getOutput())
            if used:
                oc = op.getOpcode()
                if oc in (PcodeOp.CALL, PcodeOp.CALLIND) \
                        and _callee_name(op, prog, PcodeOp) in _FREE_NAMES:
                    return "free"
                return "use"
            if is_def:
                return "redef"                    # p = <value not derived from p>  -> danger ends
            return None

        # forward walk over the basic-block CFG from the free; a reassignment kills the path
        # (so a loop's `p = strdup(); ...; free(p)` is not a false double-free — the back-edge
        # passes through the redef before reaching the next free). Under-approximate across
        # unresolved indirect flow; bias=over_approx (the agent still confirms reachability).
        from collections import deque
        freeblk = callop.getParent()
        if freeblk is None:
            return {"freed_origin": origin, "use_after_free": False, "double_free": False}
        uaf = dbl = False
        # (block, start_after_free): the free's own block starts after the free op; others at 0
        work = deque([(freeblk, True)])
        visited = set()
        steps = 0
        while work and not (uaf or dbl) and steps < 400:
            steps += 1
            blk, after_free = work.popleft()
            key = int(blk.getStart().getOffset())
            if key in visited:
                continue
            visited.add(key)
            killed = False
            seen_free = not after_free
            it = blk.getIterator()
            while it.hasNext():
                op = it.next()
                if after_free and not seen_free:
                    if op.getSeqnum() == callop.getSeqnum():
                        seen_free = True
                    continue
                k = classify(op)
                if k == "free":
                    dbl = True; break
                if k == "use":
                    uaf = True; break
                if k == "redef":
                    killed = True; break
            if not killed and not (uaf or dbl):
                for i in range(blk.getOutSize()):
                    work.append((blk.getOut(i), False))
        return {"freed_origin": origin, "use_after_free": bool(uaf), "double_free": bool(dbl)}
    except Exception:
        return {}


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
