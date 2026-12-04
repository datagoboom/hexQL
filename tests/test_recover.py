"""Name recovery by cross-binary transfer (DESIGN §P6). A stripped binary whose dangerous
strcpy is an anonymous FUN_* gets it back from a symboled reference, so the sink reappears."""
from __future__ import annotations

import pytest

from hexql.query import run_query
from hexql.spine.adapter import BinaryInfo, Call, Entities, Function, Xref
from hexql.store import FactStore
from hexql.vr.recover import recover_names


def _bin(sha):
    return BinaryInfo(path=f"/nonexistent/{sha}", sha256=sha, format="elf", arch="x86", bits=64,
                      endian="little", stripped=False, static=True, pic=False, nx=True,
                      canary=False, relro="full", fortify=False, signed=False, entropy=6.0,
                      has_overlay=False, baddr=0x400000)


def _fn(addr, name, nblocks, edges, size=0x50):
    return Function(addr=addr, name=name, size=size, nargs=2, nlocals=0, nblocks=nblocks,
                    edges=edges, complexity=max(1, edges - nblocks + 2), stackframe=0, maxbuf=0,
                    indirect_calls=0, variadic=False, recursive=False, has_loop=False,
                    canary=False, is_entry=False)


def _ents(sha, funcs):
    # caller @0x100 calls the dangerous function @0x200 (a static, importless binary)
    xrefs = [Xref(0x110, 0x200, "call")]
    calls = [Call(0x100, 0x200, site=0x110, indirect=False)]
    return Entities(binary=_bin(sha), functions=funcs, calls=calls, sections=[], imports=[],
                    exports=[], symbols=[], strings=[], vars=[], blocks=[], xrefs=xrefs)


@pytest.fixture
def pair(tmp_path):
    store = FactStore(str(tmp_path / "store"))
    ref, tgt = "r" * 64, "s" * 64
    # symboled reference: the dangerous function is named 'strcpy'
    store.write(_ents(ref, [_fn(0x100, "caller", 3, 3), _fn(0x200, "strcpy", 5, 6)]))
    # stripped target: SAME structure (same cfg sigs), but FUN_* names — strcpy is anonymous
    store.write(_ents(tgt, [_fn(0x100, "FUN_00000100", 3, 3), _fn(0x200, "FUN_00000200", 5, 6)]))
    return store, ref, tgt


def test_recover_names_maps_defaults(pair):
    store, ref, tgt = pair
    rec = recover_names(store, tgt, ref)
    assert rec[0x200]["name"] == "strcpy"            # the dangerous one, recovered
    assert rec[0x100]["name"] == "caller"
    assert rec[0x200]["method"] == "cfg_hash"        # precise rung (no bytes in this synthetic pair)


def test_sink_invisible_without_reference(pair):
    store, ref, tgt = pair
    # the stripped target: strcpy is FUN_00000200, so the call is not recognized as a sink
    assert run_query(store, tgt, "sink")["count"] == 0


def test_sink_recovered_with_reference(pair):
    store, ref, tgt = pair
    # with the symboled reference, the name transfers and the MEM_COPY sink reappears
    r = run_query(store, tgt, "sink", ref=ref)
    assert r["count"] == 1
    assert r["items"][0]["fields"]["api"] == "strcpy"
    assert r["items"][0]["fields"]["category"] == "MEM_COPY"
    # coverage reflects recovery: signatures no longer "none", and it stops reading `low`
    cov = r["coverage"]
    assert cov["names_recovered"] == 2
    assert cov["signatures"].startswith("transferred")
    assert cov["overall"] != "low"


def test_recovered_name_is_queryable(pair):
    store, ref, tgt = pair
    assert run_query(store, tgt, "function.name:strcpy", ref=ref)["count"] == 1
    assert run_query(store, tgt, "function.name:strcpy")["count"] == 0   # not without the ref
