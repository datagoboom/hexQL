"""P8 increment 1 — indirect-call resolution via harvested computed-call targets.

The Ghidra adapter can't run in a unit test, so this exercises the layer BELOW it: a
resolved indirect edge (callee set, indirect=True, resolved_by="ghidra_ref") must behave
as a real call-graph edge — feed reachability, surface in `call`, and count toward
coverage's indirect_resolved — while a still-unresolved site (callee=0) stays an honest
missing edge that does NOT manufacture reachability.
"""

from hexql.hashing import sha256_file
from hexql.query import run_query
from hexql.spine.adapter import BinaryInfo, Call, Entities, Function
from hexql.store import FactStore


def _fn(addr, name, **kw):
    base = dict(size=0x40, nargs=0, nlocals=0, nblocks=1, edges=0, complexity=1,
                stackframe=0, maxbuf=0, indirect_calls=0, indirect_resolved=0,
                variadic=False, recursive=False, has_loop=False, canary=False,
                is_entry=False)
    base.update(kw)
    return Function(addr=addr, name=name, **base)


def _entities(sha, path):
    MAIN, CALLER, VIA_RESOLVED, VIA_UNRESOLVED = 0x401000, 0x401100, 0x401200, 0x401300
    bi = BinaryInfo(path=path, sha256=sha, format="elf", arch="x86", bits=64,
                    endian="little", static=False)
    funcs = [
        _fn(MAIN, "main", is_entry=True),
        # the caller makes two indirect calls; Ghidra bound one of them (resolved), not the other
        _fn(CALLER, "dispatch", indirect_calls=2, indirect_resolved=1),
        _fn(VIA_RESOLVED, "handler_bound"),      # reachable ONLY through the resolved indirect edge
        _fn(VIA_UNRESOLVED, "handler_blind"),    # reachable ONLY through the UNresolved indirect edge
    ]
    calls = [
        Call(caller=MAIN, callee=CALLER, site=MAIN + 0x10, indirect=False),
        # resolved indirect edge → a real edge the graph must follow
        Call(caller=CALLER, callee=VIA_RESOLVED, site=CALLER + 0x20,
             indirect=True, resolved_by="ghidra_ref"),
        # unresolved indirect site → sentinel, no target bound
        Call(caller=CALLER, callee=0, site=CALLER + 0x40, indirect=True),
    ]
    return Entities(binary=bi, functions=funcs, calls=calls)


def _store(tmp_path):
    binp = tmp_path / "b.bin"
    binp.write_bytes(b"\x7fELF" + b"\x00" * 4096)
    sha = sha256_file(str(binp))
    store = FactStore(str(tmp_path / "store"))
    store.write(_entities(sha, str(binp)))
    return store, sha


def test_resolved_edge_surfaces_and_counts(tmp_path):
    store, sha = _store(tmp_path)
    # both indirect sites remain visible as indirect
    assert run_query(store, sha, "call.indirect:true")["count"] == 2
    # exactly one carries the resolution method
    assert run_query(store, sha, 'call.resolved_by:ghidra_ref')["count"] == 1
    # coverage counts the resolution honestly: 2 total, 1 resolved
    cov = run_query(store, sha, "sink")["coverage"]
    assert cov["indirect_total"] == 2
    assert cov["indirect_resolved"] == 1


def test_resolved_edge_is_a_real_graph_edge_sentinel_is_not(tmp_path):
    store, sha = _store(tmp_path)
    # the resolved indirect edge is a genuine caller→callee edge: `dispatch` reaches the bound
    # handler through it (this is what lifts reachability / `chain` out of under-approximation).
    assert run_query(store, sha, "function.callees.name:handler_bound")["count"] == 1
    # the unresolved site's callee=0 sentinel creates NO edge — `dispatch` has no graph edge to
    # the blind handler, so the missing edge stays honestly missing rather than guessing a target.
    assert run_query(store, sha, "function.callees.name:handler_blind")["count"] == 0
