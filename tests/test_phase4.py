"""Phase 4 `chain`: call-graph path queries (existence + shortest witness)."""

from __future__ import annotations

import pytest

from binocular.hashing import sha256_file
from binocular.query import QueryError, run_query
from binocular.spine.mock import MockSpineAdapter
from binocular.store import FactStore


@pytest.fixture
def store_sha(tmp_path):
    binp = tmp_path / "b.bin"
    binp.write_bytes(b"\x7fELF" + b"\x00" * 4096)
    sha = sha256_file(str(binp))
    ents = MockSpineAdapter().analyze(str(binp), sha)
    store = FactStore(str(tmp_path / "store"))
    store.write(ents)
    return store, sha


def q(store_sha, text):
    store, sha = store_sha
    return run_query(store, sha, text)


# call graph: main -> sub1,sub2,sub3 ; sub1 -> sub2 ; sub2 -> sub3
# source NETWORK (recv) in main ; sink CMD_EXEC (system) in sub1 ; MEM_COPY in main

def test_chain_source_to_sink(store_sha):
    r = q(store_sha, "chain (source.category:NETWORK) -> (sink.category:CMD_EXEC) maxhops 5")
    assert r["type"] == "path"
    assert r["exists"] is True
    assert r["hops"] == 1                                   # main -> sub1
    assert [n["name"] for n in r["witness"]][0] == "main"


def test_chain_zero_hop(store_sha):
    # source and a MEM_COPY sink both live in main -> 0-hop path
    r = q(store_sha, "chain (source.category:NETWORK) -> (sink.category:MEM_COPY) maxhops 5")
    assert r["exists"] is True
    assert r["hops"] == 0
    assert len(r["witness"]) == 1


def test_chain_to_any_sub(store_sha):
    r = q(store_sha, "chain (function.name:main) -> (function.name:sub_*) maxhops 5 limit 3")
    assert r["exists"] is True
    assert r["hops"] == 1
    assert r["count"] >= 2                                  # several 1-hop targets


def test_chain_maxhops_bound(store_sha):
    # main -> sub_* needs 1 hop; maxhops 0 must find nothing
    r = q(store_sha, "chain (function.name:main) -> (function.name:sub_*) maxhops 0")
    assert r["exists"] is False
    assert r["witness"] == []


def test_chain_empty_selector(store_sha):
    r = q(store_sha, "chain (function.name:does_not_exist) -> (sink.category:CMD_EXEC)")
    assert r["exists"] is False


def test_chain_bad_endpoint(store_sha):
    with pytest.raises(QueryError):
        q(store_sha, "chain (section.is_rwx) -> (sink.category:CMD_EXEC)")
