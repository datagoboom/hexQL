"""Phase 7: tiered read-back ladder + annotations + partial-path."""

from __future__ import annotations

import pytest

from binocular.hashing import sha256_file
from binocular.query import run_query
from binocular.readback import _partial_path, read_back
from binocular.query.context import Context
from binocular.spine.mock import MockSpineAdapter
from binocular.store import FactStore


@pytest.fixture
def ss(tmp_path):
    binp = tmp_path / "b.bin"
    binp.write_bytes(b"\x7fELF" + b"\x00" * 4096)
    sha = sha256_file(str(binp))
    store = FactStore(str(tmp_path / "store"))
    ents = MockSpineAdapter().analyze(str(binp), sha)
    store.write(ents)
    return store, sha, ents


def _mem_copy_site(store, sha):
    return run_query(store, sha, "sink.category:MEM_COPY")["items"][0]["refs"]["addr"]


def test_ladder_levels(ss):
    store, sha, _ = ss
    site = _mem_copy_site(store, sha)
    assert read_back(store, sha, site, "signature")["signature"]["name"] == "main"
    assert isinstance(read_back(store, sha, site, "outline")["blocks"], list)
    assert read_back(store, sha, site, "pcode")["pcode"]
    assert read_back(store, sha, site, "asm")["lines"]
    assert "memcpy" in read_back(store, sha, site, "decomp")["decomp"]


def test_bad_level(ss):
    store, sha, _ = ss
    with pytest.raises(ValueError):
        read_back(store, sha, 0x401000, "xyz")


def test_annotations(ss):
    store, sha, _ = ss
    site = _mem_copy_site(store, sha)
    rb = read_back(store, sha, site, "signature")
    assert rb["function"]["name"] == "main"
    apis = {a["api"] for a in rb["annotations"]}
    assert {"memcpy", "strcpy"} <= apis            # main's sinks are annotated
    for a in rb["annotations"]:
        assert a["tainted"] in ("tainted", "untainted", "undetermined")


def test_partial_path(ss):
    store, sha, ents = ss
    ctx = Context(store, sha)
    sub1 = ents.functions[1].addr
    pp = _partial_path(ctx, sub1)                  # flow from source (main) to sub_1
    names = [n["name"] for n in pp["flow"]]
    assert names and names[0] == "main" and names[-1].startswith("sub_")
    assert pp["stops_at"]["addr"] == sub1
