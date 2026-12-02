"""Phase 2 evaluator: scalars, booleans, traversal, collections, clauses, errors.

Builds a real store from the mock adapter, then drives run_query end-to-end.
"""

from __future__ import annotations

import pytest

from binocular.hashing import sha256_file
from binocular.query import QueryError, run_query
from binocular.spine.mock import MockSpineAdapter
from binocular.store import FactStore


@pytest.fixture
def store_sha(tmp_path):
    binp = tmp_path / "b.bin"
    binp.write_bytes(b"\x7fELF" + b"\x00" * 2048)
    sha = sha256_file(str(binp))
    ents = MockSpineAdapter().analyze(str(binp), sha)
    store = FactStore(str(tmp_path / "store"))
    store.write(ents)
    return store, sha, ents


def q(store_sha, text):
    store, sha, _ = store_sha
    return run_query(store, sha, text)


# ---- scalars ----------------------------------------------------------------

def test_scalar_exact_and_glob(store_sha):
    assert q(store_sha, "function.name:main")["count"] == 1
    assert q(store_sha, "function.name:main")["items"][0]["addr"] == 0x401000
    assert q(store_sha, "function.name:sub_*")["count"] == 3


def test_int_compare_and_addr(store_sha):
    assert q(store_sha, "function.size>0")["count"] == 4
    assert q(store_sha, "function.addr:0x401000")["count"] == 1


def test_bare_root_all(store_sha):
    assert q(store_sha, "function")["count"] == 4


# ---- booleans ---------------------------------------------------------------

def test_and_or_not(store_sha):
    assert q(store_sha, "function.name:sub_* and function.size>0")["count"] == 3
    assert q(store_sha, "not function.name:main")["count"] == 3
    assert q(store_sha, "function.name:main or function.name:sub_*")["count"] == 4


# ---- traversal + collections ------------------------------------------------

def test_collection_count(store_sha):
    # callees>0: main, sub_1, sub_2  (sub_3 is a leaf)
    assert q(store_sha, "function.callees.count>0")["count"] == 3
    # exactly 3 callees: only main
    assert q(store_sha, "function.callees.count:3")["count"] == 1


def test_traversal_existential(store_sha):
    # functions whose callers include main -> all three subs
    assert q(store_sha, "function.callers.name:main")["count"] == 3
    # nobody calls main
    assert q(store_sha, "function.callees.name:main")["count"] == 0


# ---- clauses ----------------------------------------------------------------

def test_order_by_limit(store_sha):
    _, _, ents = store_sha
    top_addr = max(f.addr for f in ents.functions)
    r = q(store_sha, "function order_by function.addr desc limit 1")
    assert r["returned"] == 1 and r["count"] == 4
    assert r["items"][0]["addr"] == top_addr


def test_group_by(store_sha):
    r = q(store_sha, "function group_by function.size")
    assert r["type"] == "aggregate"
    assert sum(row["count"] for row in r["rows"]) == 4


# ---- errors -----------------------------------------------------------------

def test_errors(store_sha):
    with pytest.raises(QueryError):
        q(store_sha, "function.name:main and call.callee:0")   # multi-root
    with pytest.raises(QueryError):
        q(store_sha, "function.bogus:1")                        # unknown field
    with pytest.raises(QueryError):
        q(store_sha, "function..name:x")                        # parse error
