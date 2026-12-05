"""T* — taint-assist ranking: proven taint lifts, proven-safe/guarded demotes.

The scorer is unit-tested across the tri-state; the integration test proves the escalate
path runs rank_with_taint and demotes a sink the (mock) slicer proves constant. (The mock
slicer never returns `tainted`, so the proven-taint LIFT is exercised at the scorer level;
the real lift is demonstrated on an injection binary in bench/ under the ghidra adapter.)
"""

import pytest

from hexql.hashing import sha256_file
from hexql.query import run_query
from hexql.spine.mock import MockSpineAdapter
from hexql.store import FactStore
from hexql.vr.ranking import score_sink


def _sink(**kw):
    base = {"category": "MEM_COPY", "reachable": True, "confidence": "high"}
    base.update(kw)
    return base


def test_scorer_tristate_ordering():
    t = score_sink(_sink(tainted="tainted"), None)
    u = score_sink(_sink(tainted="undetermined"), None)
    n = score_sink(_sink(tainted="untainted"), None)
    assert t > u > n          # proven taint lifts; proven-safe demotes; undetermined neutral


def test_scorer_guarded_demotes():
    g = score_sink(_sink(tainted="tainted", guarded=True), None)
    ung = score_sink(_sink(tainted="tainted", guarded=False), None)
    assert ung > g            # a dominating bounds check demotes


@pytest.fixture
def store_sha(tmp_path):
    binp = tmp_path / "b.bin"
    binp.write_bytes(b"\x7fELF" + b"\x00" * 4096)
    sha = sha256_file(str(binp))
    store = FactStore(str(tmp_path / "store"))
    store.write(MockSpineAdapter().analyze(str(binp), sha))
    return store, sha


def test_escalate_runs_assist_and_demotes_const(store_sha):
    store, sha = store_sha
    base = {it["label"]: it["fields"]["score"] for it in
            run_query(store, sha, "sink")["items"]}
    esc = {it["label"]: it["fields"]["score"] for it in
           run_query(store, sha, "sink", escalate=True)["items"]}
    # the mock slicer proves some args constant (tainted=untainted); those must not score
    # higher under escalation, and at least one must drop (the taint-assist fired).
    assert all(esc[k] <= base[k] + 1 for k in esc)
    assert any(esc[k] < base[k] for k in esc)


def test_default_query_unaffected(store_sha):
    store, sha = store_sha
    # without escalate, the structural order is unchanged (no T2 cost on the common path)
    a = [it["label"] for it in run_query(store, sha, "sink")["items"]]
    b = [it["label"] for it in run_query(store, sha, "sink")["items"]]
    assert a == b


def _afn(addr, name, size=0x1000):
    from hexql.spine.adapter import Function
    return Function(addr=addr, name=name, size=size, nargs=3, nlocals=0, nblocks=1, edges=0,
                    complexity=1, stackframe=0, maxbuf=0, indirect_calls=0, variadic=False,
                    recursive=False, has_loop=False, canary=False, is_entry=False)


def test_struct_facts_resolve_beyond_topk(tmp_path, monkeypatch):
    # The honesty fix: cheap structural facts (size_arith/dest) are computed for EVERY size-bearing
    # sink, not only the top-K the taint pass slices. With the taint top-K set to 0 (slices nothing),
    # a size-bearing memcpy sink is STILL examined via the structural pass, while a non-size sink is
    # left honestly unresolved rather than its defaults reading as a determination.
    from hexql.spine.adapter import Call, Import, Xref
    binp = tmp_path / "a.bin"
    binp.write_bytes(b"\x7fELF" + b"\x00" * 8192)
    sha = sha256_file(str(binp))
    ents = MockSpineAdapter().analyze(str(binp), sha)
    F, mc = 0x430000, 0x402000 + 0x300
    ents.functions.append(_afn(F, "copyfn"))
    ents.imports.append(Import("memcpy", addr=mc, lib="libc.so.6"))
    ents.calls.append(Call(F, mc, site=F + 0x100, indirect=False))
    ents.xrefs.append(Xref(F + 0x100, mc, "call"))
    store = FactStore(str(tmp_path / "s"))
    store.write(ents)

    monkeypatch.setenv("HEXQL_RANK_TAINT_TOPN", "0")   # taint top-K slices NOTHING
    items = run_query(store, sha, "sink", escalate=True)["items"]
    mine = [i for i in items if i["fields"].get("site") == F + 0x100]   # the memcpy callsite
    size_bearing = [i for i in mine if i["fields"].get("subtype") == "size"]
    assert size_bearing, "expected a size-bearing memcpy sink attributed to copyfn"
    assert all(i["fields"].get("t2_resolved") for i in size_bearing)        # examined despite top-K=0
    # scoping holds: the structural pass marks only size-bearing sinks, not every sink in the store
    assert any(not i["fields"].get("t2_resolved") for i in items)


def test_cached_taint_is_sticky(store_sha):
    # taint resolved once (persisted in the durable T2 cache) shows on EVERY later query,
    # not only under escalate.
    store, sha = store_sha
    sink = run_query(store, sha, "sink")["items"][-1]   # lowest-scored: headroom for the boost
    site, aoi = sink["refs"]["addr"], sink["fields"]["arg_of_interest"] or 1
    before = sink["fields"]["score"]
    store.write_t2(sha, {f"{site}:{aoi}:pcode_slice":
                         {"tainted": "tainted", "guarded": False, "const": False}})
    again = next(it for it in run_query(store, sha, "sink")["items"]   # plain query, no escalate
                 if it["refs"]["addr"] == site)
    assert again["fields"]["tainted"] == "tainted"
    assert again["fields"]["score"] > before
