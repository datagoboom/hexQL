"""`chain ... avoiding (<selector>)` — absence-detection composition (DESIGN_V2 §12 C1,
Phase 4). A handler that reaches a sink on a path crossing no authz guard is the lead.

Scenario (one store):
    handle_a ─► gate_a ─► sink_fn_a(execve)      gate_a also calls check_permission (authz)
    handle_b ─────────► sink_fn_b(execve)        no guard on this path
So the handle_a→sink path is GUARDED (crosses gate_a); handle_b→sink is UNGUARDED.
"""
from __future__ import annotations

import pytest

from hexql.hashing import sha256_file
from hexql.query import run_query
from hexql.spine.adapter import Call, Function, Import, Xref
from hexql.spine.mock import MockSpineAdapter
from hexql.store import FactStore


def _fn(addr, name, size=0x100):
    return Function(addr=addr, name=name, size=size, nargs=1, nlocals=0, nblocks=1, edges=0,
                    complexity=1, stackframe=0, maxbuf=0, indirect_calls=0, variadic=False,
                    recursive=False, has_loop=False, canary=False, is_entry=False)


@pytest.fixture
def store_paths(tmp_path):
    binp = tmp_path / "b.bin"
    binp.write_bytes(b"\x7fELF" + b"\x00" * 4096)
    sha = sha256_file(str(binp))
    ents = MockSpineAdapter().analyze(str(binp), sha)

    HA, GA, SA, HB, SB, CP = (0x410000, 0x411000, 0x412000, 0x413000, 0x414000, 0x415000)
    ents.functions += [
        _fn(HA, "handle_a"), _fn(GA, "gate_a"), _fn(SA, "sink_fn_a"),
        _fn(HB, "handle_b"), _fn(SB, "sink_fn_b"), _fn(CP, "check_permission"),
    ]
    execve = 0x402000 + 0x200
    ents.imports.append(Import("execve", addr=execve, lib="libc.so.6"))

    # call-graph edges (traversal) — functions only
    ents.calls += [
        Call(HA, GA, site=HA + 0x10, indirect=False),
        Call(GA, SA, site=GA + 0x10, indirect=False),
        Call(GA, CP, site=GA + 0x20, indirect=False),   # gate_a performs the authz check
        Call(HB, SB, site=HB + 0x10, indirect=False),
    ]
    # xrefs (enrich): the authz guard call + the two execve sink calls
    ents.xrefs += [
        Xref(GA + 0x20, CP, "call"),        # guard: gate_a -> check_permission
        Xref(SA + 0x10, execve, "call"),    # sink: sink_fn_a -> execve
        Xref(SB + 0x10, execve, "call"),    # sink: sink_fn_b -> execve
    ]
    store = FactStore(str(tmp_path / "store"))
    store.write(ents)
    return store, sha


def q(store_sha, text):
    store, sha = store_sha
    return run_query(store, sha, text)


def test_setup_sane(store_paths):
    # the guard and the two sinks are enumerated, is_handler marks the entries
    assert q(store_paths, "guard.kind:authz")["count"] == 1
    assert q(store_paths, "sink.api:execve")["count"] == 2
    assert q(store_paths, "function.is_handler function.name:handle_a")["count"] == 1
    assert q(store_paths, "function.is_handler function.name:handle_b")["count"] == 1


def test_guard_masks_the_path(store_paths):
    # handle_a reaches the execve sink...
    base = q(store_paths, "chain (function.name:handle_a) -> (sink.api:execve)")
    assert base["exists"] is True
    assert base["hops"] == 2                     # handle_a -> gate_a -> sink_fn_a
    # ...but only through gate_a, which performs the authz check — so avoiding it: no path
    guarded = q(store_paths, "chain (function.name:handle_a) -> (sink.api:execve) "
                             "avoiding (guard.kind:authz)")
    assert guarded["exists"] is False
    assert guarded["avoided"] == 1               # gate_a was the wall


def test_unguarded_path_survives(store_paths):
    # handle_b reaches the sink with no guard on the path — the lead that survives avoiding
    r = q(store_paths, "chain (function.name:handle_b) -> (sink.api:execve) "
                       "avoiding (guard.kind:authz)")
    assert r["exists"] is True
    assert r["hops"] == 1                         # handle_b -> sink_fn_b, no guard crossed


def test_handler_wide_query(store_paths):
    # the whole attack surface at once: a handler reaching execve with no authz on the path.
    # handle_a is masked (guarded), handle_b survives → exists via the unguarded handler.
    r = q(store_paths, "chain (function.is_handler) -> (sink.api:execve) "
                       "avoiding (guard.kind:authz)")
    assert r["exists"] is True
    assert r["witness"][0]["name"] == "handle_b"  # the surviving (unguarded) entry
