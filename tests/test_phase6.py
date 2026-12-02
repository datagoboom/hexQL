"""Phase 6: lazy T2 arg provenance (sink.arg[N].*), the planner, fan-out guard, /explain."""

from __future__ import annotations

import pytest

from binocular.hashing import sha256_file
from binocular.query import QueryError, explain_query, run_query
from binocular.query import evaluator
from binocular.spine.mock import MockSpineAdapter
from binocular.store import FactStore


@pytest.fixture
def ss(tmp_path):
    binp = tmp_path / "b.bin"
    binp.write_bytes(b"\x7fELF" + b"\x00" * 4096)
    sha = sha256_file(str(binp))
    store = FactStore(str(tmp_path / "store"))
    store.write(MockSpineAdapter().analyze(str(binp), sha))
    return store, sha


def q(ss, text, **kw):
    return run_query(ss[0], ss[1], text, **kw)


def test_arg_fields_partition_sinks(ss):
    # every sink's arg[1] is either const or not — counts must sum to the 4 sinks
    c_true = q(ss, "sink.arg[1].const:true")["count"]
    c_false = q(ss, "sink.arg[1].const:false")["count"]
    assert c_true + c_false == 4
    # const args are provably untainted under pcode_slice
    assert q(ss, "sink.arg[1].const:true and sink.arg[1].tainted:untainted")["count"] == c_true


def test_arg_origin(ss):
    # a const arg has origin 'const'
    assert q(ss, "sink.arg[1].origin:const")["count"] == q(ss, "sink.arg[1].const:true")["count"]


def test_bad_arg_path(ss):
    with pytest.raises(QueryError):
        q(ss, "sink.arg[1]")                     # missing value field
    with pytest.raises(QueryError):
        q(ss, "sink.arg[1].bogus:1")             # unknown arg field


def test_explain_counts(ss):
    ex = explain_query(ss[0], ss[1], "sink.category:MEM_COPY sink.arg[3].tainted:tainted")
    assert ex["candidates_after_t1"] == 2        # 2 MEM_COPY sinks survive the T1 filter
    assert ex["t2_slices_required"] == 2         # 1 arg index x 2 candidates
    assert ex["would_refuse"] is False


def test_fanout_guard(ss, monkeypatch):
    monkeypatch.setattr(evaluator, "MAX_T2_FANOUT", 0)
    # no T1 filter, no limit -> would slice all sinks -> refuse
    with pytest.raises(QueryError) as e:
        q(ss, "sink.arg[1].tainted:tainted")
    assert e.value.payload and e.value.payload["would_refuse"] is True
    # a limit lifts the guard
    q(ss, "sink.arg[1].tainted:tainted limit 10")
