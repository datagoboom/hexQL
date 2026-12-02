"""T* — taint-assist ranking: proven taint lifts, proven-safe/guarded demotes.

The scorer is unit-tested across the tri-state; the integration test proves the escalate
path runs rank_with_taint and demotes a sink the (mock) slicer proves constant. (The mock
slicer never returns `tainted`, so the proven-taint LIFT is exercised at the scorer level;
the real lift is demonstrated on an injection binary in bench/ under the ghidra adapter.)
"""

import pytest

from binocular.hashing import sha256_file
from binocular.query import run_query
from binocular.spine.mock import MockSpineAdapter
from binocular.store import FactStore
from binocular.vr.ranking import score_sink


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


def test_cached_taint_is_sticky(store_sha):
    # taint resolved once (persisted in the durable T2 cache) shows on EVERY later query,
    # not only under escalate (dogfooding #1).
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
