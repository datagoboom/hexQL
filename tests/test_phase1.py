"""Phase 1 structural entities: sections, imports, strings, symbols, xrefs, hardening,
function metrics, graph-derived reachability, and cross-entity traversal."""

from __future__ import annotations

import pytest

from binocular.hashing import sha256_file
from binocular.query import run_query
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


def test_binary_singleton(store_sha):
    assert q(store_sha, "binary.format:elf")["count"] == 1
    assert q(store_sha, "binary")["count"] == 1


def test_sections(store_sha):
    assert q(store_sha, "section.is_rwx")["count"] == 1           # the W^X violation
    assert q(store_sha, "section.perms:rwx")["count"] == 1
    assert q(store_sha, "section.is_code")["count"] == 2          # .text + .bss_rwx


def test_imports(store_sha):
    assert q(store_sha, "import")["count"] == 7
    assert q(store_sha, "import.name:memcpy")["count"] == 1
    assert q(store_sha, "import.lib:libc*")["count"] == 7


def test_strings(store_sha):
    assert q(store_sha, "string.class:fmt")["count"] == 1
    assert q(store_sha, "string.class:url")["count"] == 1
    assert q(store_sha, 'string.value:*sh')["count"] == 1        # /bin/sh


def test_symbols_exports_xrefs(store_sha):
    assert q(store_sha, "symbol.name:main")["count"] == 1
    assert q(store_sha, "export.name:main")["count"] == 1
    # 5 call-graph edges + 6 import call-sites (incl. snprintf barrier), + 1 data xref
    assert q(store_sha, "xref.type:call")["count"] == 11
    assert q(store_sha, "xref")["count"] == 12


def test_function_metrics_and_reachability(store_sha):
    assert q(store_sha, "function.is_entry")["count"] == 1
    assert q(store_sha, "function.reachable")["count"] == 4      # all reachable from main
    assert q(store_sha, "function.entry_distance:0")["count"] == 1
    assert q(store_sha, "function.reachable:false")["count"] == 0
    assert q(store_sha, "function.maxbuf>0")["count"] >= 1


def test_cross_entity_traversal(store_sha):
    # every function has a char[256] buffer var
    assert q(store_sha, "function.vars.is_buffer")["count"] == 4
    assert q(store_sha, "function.vars.count:2")["count"] == 4
    assert q(store_sha, "function.blocks.count>0")["count"] == 4
