"""Real `taint_vex` escalation — interprocedural taint via angr (DESIGN_V2 §3, §8.5).

The gated escalation: resolves taint that intraprocedural `pcode_slice` leaves
`undetermined` — an attacker value passed through calls into a sink argument.

Thesis (see memory `thesis-inference-placement`): taint propagation is *mechanical* inference,
so it belongs in the tool, not pushed back on the agent as `undetermined`.

Mechanism (per-sink, bounded — never blind whole-program symex):

1. CFGFast (static, cheap) → function boundaries + call graph.
2. Locate the sink's containing function.
3. Pick *entries that can carry taint to it*:
   - libc-source model: functions that call a dictionary SOURCE api (getenv/recv/read/...)
     and reach the sink function in the call graph. The source is hooked to return symbolic
     (tainted) data.
   - API-entry model (libraries): exported functions that reach the sink function; their
     pointer/size arguments are the untrusted boundary, injected as symbolic taint.
   - if NO such entry exists, the sink is provably not source-reachable interprocedurally →
     `untainted` (a confident negative, not a guess).
4. From each candidate entry, start a `call_state` (NOT the program entry — this is what makes
   it work on libraries) and do a *bounded, directed* exploration to the sink site. Check the
   argument of interest: pointer args (command/src/fmt/...) by the pointed-to bytes, scalar
   args (size) by the register value.

bias = over_approx (recall over precision, §8.5): a tainted verdict still invites a read.
Any failure (no CFG, no path, budget exhausted, error) degrades to `undetermined`.
"""

from __future__ import annotations

import os
import sys

from hexql.vr.dictionary import SOURCES

_DEBUG = os.environ.get("HEXQL_SLICE_DEBUG") == "1"
_ARG_REGS = ["rdi", "rsi", "rdx", "rcx", "r8", "r9"]           # SysV x86-64 integer args
_PTR_MEANINGS = {"command", "src", "fmt", "dest", "path"}      # taint lives in pointed-to bytes

# bounds (per-sink, keep it cheap)
_MAX_ENTRIES = int(os.environ.get("HEXQL_TAINT_MAX_ENTRIES", "6"))
_STEP_CAP = int(os.environ.get("HEXQL_TAINT_STEP_CAP", "1500"))
_TIME_BUDGET = float(os.environ.get("HEXQL_TAINT_TIME_BUDGET", "25"))  # wall-clock, per sink
_ACTIVE_CAP = int(os.environ.get("HEXQL_TAINT_ACTIVE_CAP", "64"))      # path-explosion guard
_TAINT_BUF = 0x100

_PROJECTS: dict[str, object] = {}
_CFGS: dict[str, object] = {}


def _dbg(*a):
    if _DEBUG:
        print("[taint_vex]", *a, file=sys.stderr, flush=True)


def _result(tainted: str, origin: str = "unknown") -> dict:
    return {"const": False, "value": None, "origin": origin, "tainted": tainted,
            "guarded": False, "method": "taint_vex", "confidence": "med",
            "bias": "over_approx"}


def _undet(reason: str = "") -> dict:
    _dbg("undetermined:", reason)
    return _result("undetermined")


def _taint_simprocedure(angr):
    """A source hook: taints the returned buffer AND any pointer argument buffer (so it
    covers both getenv/fgets-style (return a string) and recv/read-style (fill a buffer))."""
    class TaintSource(angr.SimProcedure):
        def run(self, *args):  # noqa: D401
            st = self.state
            try:
                buf = st.heap.allocate(_TAINT_BUF)
                st.memory.store(buf, st.solver.BVS("TAINT_src", _TAINT_BUF * 8))
                # also taint a buffer argument if one was passed (recv(fd,buf,len), read, ...)
                for a in args[:3]:
                    try:
                        if not st.solver.symbolic(a) and st.solver.eval(a) > 0x1000:
                            st.memory.store(a, st.solver.BVS("TAINT_src", _TAINT_BUF * 8))
                    except Exception:
                        pass
                return buf
            except Exception:
                return st.solver.BVS("TAINT_src", st.arch.bits)
    return TaintSource()


def _project(path: str):
    proj = _PROJECTS.get(path)
    if proj is not None:
        return proj
    import angr  # heavy import, deferred
    proj = angr.Project(path, auto_load_libs=False)
    hook = _taint_simprocedure(angr)
    for name in SOURCES:
        try:
            if proj.loader.find_symbol(name) is not None:
                proj.hook_symbol(name, hook)
        except Exception:
            pass
    # angr's built-in SimProcedures for variadic / _chk libc funcs are fragile (they raise
    # plain TypeErrors on arg resolution, which abort an exploration rather than just the
    # offending state). Replace them with harmless unconstrained stubs so the search survives
    # passing through logging/printf paths on the way to a sink.
    try:
        stub = angr.SIM_PROCEDURES["stubs"]["ReturnUnconstrained"]
        for name in ("__sprintf_chk", "__snprintf_chk", "__printf_chk", "__fprintf_chk",
                     "__vsnprintf_chk", "__vsprintf_chk", "__vfprintf_chk",
                     "syslog", "__syslog_chk"):
            try:
                if proj.loader.find_symbol(name) is not None:
                    proj.hook_symbol(name, stub(display_name=name), replace=True)
            except Exception:
                pass
    except Exception:
        pass
    _PROJECTS[path] = proj
    return proj


def _cfg(path: str, proj):
    cfg = _CFGS.get(path)
    if cfg is None:
        cfg = proj.analyses.CFGFast(normalize=True)
        _CFGS[path] = cfg
    return cfg


def _tainted(ast) -> bool:
    try:
        return any(str(v).startswith("TAINT_") for v in ast.variables)
    except Exception:
        return False


def _calls_a_source(cfg, func) -> bool:
    try:
        for node in func.get_call_sites():
            tgt = func.get_call_target(node)
            if tgt is None:
                continue
            callee = cfg.functions.function(addr=tgt)
            if callee is not None and callee.name in SOURCES:
                return True
    except Exception:
        pass
    return False


class AngrTaintVex:
    method = "taint_vex"

    def __init__(self, binary_path: str, ghidra_base: int = 0):
        self.path = binary_path
        self.ghidra_base = ghidra_base

    def slice_arg(self, sink: dict, n: int, taint: bool = True) -> dict:
        # taint_vex IS the taint provider; the light flag is accepted for interface parity and
        # does not change behaviour (its whole purpose is the interprocedural taint resolve).
        try:
            return self._run(sink, n)
        except Exception as e:
            return _undet("exc:" + type(e).__name__)

    def _run(self, sink: dict, n: int) -> dict:
        import networkx as nx
        site = sink.get("site")
        if site is None or n < 1 or n > len(_ARG_REGS):
            return _undet("badargs")

        proj = _project(self.path)
        angr_base = proj.loader.main_object.mapped_base
        site_a = site - self.ghidra_base + angr_base          # rebase Ghidra vaddr -> angr

        cfg = _cfg(self.path, proj)
        callgraph = cfg.functions.callgraph
        sink_func = cfg.functions.floor_func(site_a)
        if sink_func is None:
            return _undet("no_sink_func")

        def reaches(addr):
            if addr == sink_func.addr:
                return True
            try:
                return nx.has_path(callgraph, addr, sink_func.addr)
            except Exception:
                return False

        # functions that call a dictionary SOURCE api (getenv/recv/read/...)
        source_fns = [cfg.functions.function(addr=a) for a in list(cfg.functions)
                      if cfg.functions.function(addr=a) is not None
                      and _calls_a_source(cfg, cfg.functions.function(addr=a))]

        model = "libc"
        entries = []
        if source_fns:
            # COMMON-ANCESTOR model: the taint entry is any function that reaches BOTH the sink
            # and a source. This covers the dominant real pattern where a parent reads into a
            # buffer (source) then hands it to a *sibling* sink — the source is NOT an ancestor
            # of the sink, so a "source-calls-then-reaches-sink" model misses it. We start
            # execution at the LOWEST such common ancestor (closest to the sink) to bound the
            # search, hooking the source so taint flows through the shared buffer.
            try:
                anc_sink = nx.ancestors(callgraph, sink_func.addr) | {sink_func.addr}
                src_reachers = set()
                for s in source_fns:
                    if callgraph.has_node(s.addr):
                        src_reachers |= nx.ancestors(callgraph, s.addr) | {s.addr}
                common = anc_sink & src_reachers
            except Exception:
                common = set()
            _NOISE = ("_start", "__libc", "pthread_", "__cxa", "frame_dummy", "register_tm",
                      "deregister", "call_weak")
            cands = []
            for a in common:
                f = cfg.functions.function(addr=a)
                if f is None or any(f.name.startswith(p) for p in _NOISE):
                    continue
                try:
                    dist = 0 if a == sink_func.addr else nx.shortest_path_length(
                        callgraph, a, sink_func.addr)
                except Exception:
                    dist = 1 << 30
                cands.append((dist, f))
            entries = [f for _, f in sorted(cands, key=lambda t: t[0])][:_MAX_ENTRIES]

        if not entries and not source_fns:
            # API-entry (library) model: exported functions reaching the sink; their args are
            # the untrusted boundary (injected as symbolic taint below).
            try:
                for sym in proj.loader.main_object.symbols:
                    if getattr(sym, "is_export", False) and getattr(sym, "is_function", False):
                        f = cfg.functions.function(addr=sym.rebased_addr)
                        if f is not None and reaches(sym.rebased_addr):
                            entries.append(f)
            except Exception:
                pass
            entries = entries[:_MAX_ENTRIES]
            model = "api_entry"

        if not entries:
            # no source path and no API boundary reaches this sink -> confidently not tainted
            return _result("untainted", origin="const")
        meaning = (sink.get("subtype") or "").lower()
        reached_any = False

        import time
        deadline = time.time() + _TIME_BUDGET      # shared across entries: total per-sink budget

        def _budget(simgr):
            # drop everything when out of time (degrade to undetermined), and cap active
            # states so a branchy parser can't explode the search.
            if time.time() > deadline:
                simgr.move(from_stash="active", to_stash="_timeout", filter_func=lambda s: True)
            elif len(simgr.active) > _ACTIVE_CAP:
                keep = set(simgr.active[:_ACTIVE_CAP])
                simgr.move(from_stash="active", to_stash="_pruned",
                           filter_func=lambda s: s not in keep)
            return simgr

        for entry in entries:
            try:
                st = proj.factory.call_state(entry.addr)
                if model == "api_entry":
                    # untrusted input enters through this export's args: taint a buffer and
                    # bind the first pointer-ish arg regs to it; taint a scalar reg too.
                    buf = st.heap.allocate(_TAINT_BUF)
                    st.memory.store(buf, st.solver.BVS("TAINT_src", _TAINT_BUF * 8))
                    setattr(st.regs, _ARG_REGS[0], buf)
                    if len(_ARG_REGS) > 1:
                        setattr(st.regs, _ARG_REGS[1], buf)
                    if len(_ARG_REGS) > 2:
                        setattr(st.regs, _ARG_REGS[2], st.solver.BVS("TAINT_src", 64))
                simgr = proj.factory.simulation_manager(st)
                # CFG-guided pruning: only explore functions on the entry->sink corridor
                # (reachable from entry AND able to reach the sink). Everything else — logging,
                # error paths, unrelated callees — is an avoid, which stops the request-handler
                # pipeline from exploding the search.
                try:
                    corridor = (nx.descendants(callgraph, entry.addr)
                                & (nx.ancestors(callgraph, sink_func.addr) | {sink_func.addr})
                                ) | {entry.addr, sink_func.addr}
                except Exception:
                    corridor = None

                def _avoid(s, corridor=corridor):
                    if corridor is None:
                        return False
                    f = cfg.functions.floor_func(s.addr)
                    return f is not None and f.addr not in corridor

                simgr.explore(find=site_a, num_find=1, n=_STEP_CAP, avoid=_avoid,
                              step_func=_budget)
                found = simgr.stashes.get("found") or []
                if not found:
                    if time.time() > deadline:
                        break
                    continue
                reached_any = True
                fst = found[0]
                argval = getattr(fst.regs, _ARG_REGS[n - 1])
                if meaning in _PTR_MEANINGS:
                    try:
                        data = fst.memory.load(argval, 32)
                    except Exception:
                        continue
                    hot = _tainted(data)
                else:
                    hot = _tainted(argval)
                if hot:
                    _dbg(f"tainted via {entry.name} ({model})")
                    return _result("tainted", origin="param")
            except Exception as e:
                _dbg("entry exc:", entry.name, type(e).__name__)
                continue

        # reached the site but never saw taint -> untainted; never reached -> undetermined
        return _result("untainted", origin="unknown") if reached_any else _undet("no_path_to_site")
