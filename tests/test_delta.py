"""The `delta` root + diff service (DESIGN §6.1, P5): a query naming a `base` resolves `delta`
against the cached cross-version correspondence. Two binaries, one store, a controlled diff."""
from __future__ import annotations

import pytest

from hexql.query import run_query
from hexql.spine.adapter import BinaryInfo, Entities, Function
from hexql.store import FactStore
from hexql.vr.diff import get_diff


def _bin(sha):
    return BinaryInfo(path=f"/nonexistent/{sha}", sha256=sha, format="elf", arch="x86", bits=64,
                      endian="little", stripped=False, static=False, pic=False, nx=True,
                      canary=False, relro="full", fortify=False, signed=False, entropy=6.0,
                      has_overlay=False, baddr=0x400000)


def _fn(addr, name, nblocks, edges, size):
    return Function(addr=addr, name=name, size=size, nargs=1, nlocals=0, nblocks=nblocks,
                    edges=edges, complexity=max(1, edges - nblocks + 2), stackframe=0, maxbuf=0,
                    indirect_calls=0, variadic=False, recursive=False, has_loop=False,
                    canary=False, is_entry=False)


def _ents(sha, funcs):
    return Entities(binary=_bin(sha), functions=funcs, calls=[], sections=[], imports=[],
                    exports=[], symbols=[], strings=[], vars=[], blocks=[], xrefs=[])


@pytest.fixture
def store_pair(tmp_path):
    store = FactStore(str(tmp_path / "store"))
    base = "a" * 64
    tgt = "b" * 64
    store.write(_ents(base, [
        _fn(0x100, "keep1", 3, 3, 16), _fn(0x200, "keep2", 5, 6, 48), _fn(0x300, "gone", 9, 12, 128),
    ]))
    store.write(_ents(tgt, [
        _fn(0x100, "keep1", 3, 3, 16), _fn(0x200, "keep2", 5, 6, 48), _fn(0x400, "newfn", 11, 15, 200),
    ]))
    return store, base, tgt


def Q(store_pair, q):
    store, base, tgt = store_pair
    return run_query(store, tgt, q, base=base)


def test_no_base_no_delta(store_pair):
    store, base, tgt = store_pair
    assert run_query(store, tgt, "delta")["count"] == 0          # delta only exists in diff context


def test_delta_change_kinds(store_pair):
    assert Q(store_pair, "delta")["count"] == 4                   # 2 matched + 1 added + 1 removed
    assert Q(store_pair, "delta.change_kind:modified")["count"] == 2
    assert Q(store_pair, "delta.change_kind:added")["count"] == 1
    assert Q(store_pair, "delta.change_kind:removed")["count"] == 1


def test_delta_added_and_removed_names(store_pair):
    added = Q(store_pair, "delta.change_kind:added")["items"][0]["fields"]
    assert added["name"] == "newfn" and added["base_addr"] is None
    removed = Q(store_pair, "delta.change_kind:removed")["items"][0]["fields"]
    assert removed["base_name"] == "gone" and removed["target_addr"] is None


def test_delta_function_relation_composes(store_pair):
    # delta.function resolves on the TARGET side — the whole function vocabulary composes
    r = Q(store_pair, "delta.change_kind:modified delta.function.name:keep2")
    assert r["count"] == 1


def test_delta_provenance(store_pair):
    # structural (no bytes) matches are cfg_hash / under_approx — honest about not proving identity
    m = Q(store_pair, "delta.change_kind:modified")["items"][0]["fields"]
    assert m["match_method"] == "cfg_hash"
    assert m["bias"] == "under_approx"


def test_diff_service_caches(store_pair):
    store, base, tgt = store_pair
    d1 = get_diff(store, base, tgt)
    assert store.read_diff(base, tgt) is not None                # written through
    d2 = get_diff(store, base, tgt)                              # served from cache
    assert d1["coverage"] == d2["coverage"]
    assert d1["coverage"]["matched"] == 2
