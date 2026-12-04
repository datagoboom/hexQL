"""Lineage (full-history) diffing (DESIGN §6.2, P5b): transitive lineage-id + lifespan over an
ordered release sequence. Three synthetic versions with a controlled evolution."""
from __future__ import annotations

import pytest

from hexql.spine.adapter import BinaryInfo, Entities, Function
from hexql.store import FactStore
from hexql.vr.lineage import build_lineage


def _bin(sha, version=""):
    return BinaryInfo(path=f"/nonexistent/{sha}", sha256=sha, format="elf", arch="x86", bits=64,
                      endian="little", stripped=False, static=False, pic=False, nx=True,
                      canary=False, relro="full", fortify=False, signed=False, version=version,
                      entropy=6.0, has_overlay=False, baddr=0x400000)


def _fn(addr, name, nblocks, edges, size):
    return Function(addr=addr, name=name, size=size, nargs=1, nlocals=0, nblocks=nblocks,
                    edges=edges, complexity=max(1, edges - nblocks + 2), stackframe=0, maxbuf=0,
                    indirect_calls=0, variadic=False, recursive=False, has_loop=False,
                    canary=False, is_entry=False)


def _ents(sha, funcs, version=""):
    return Entities(binary=_bin(sha, version), functions=funcs, calls=[], sections=[], imports=[],
                    exports=[], symbols=[], strings=[], vars=[], blocks=[], xrefs=[])


def test_version_check_flags_mismatch(tmp_path):
    # §6.2: declared release label vs version extracted from the binary; a disagreement is flagged
    # (repackaged / mislabeled). Declared ordering stays authoritative — this only reports.
    store = FactStore(str(tmp_path / "store"))
    a, b = "a" * 64, "b" * 64
    store.write(_ents(a, [A], version="2.4.1.0"))   # declared 2.5 -> extracted 2.4.1.0 -> MISMATCH
    store.write(_ents(b, [B], version="1.1.4.0"))   # declared 1.1 -> extracted 1.1.4.0 -> ok
    lin = build_lineage(store, [(a, "2.5"), (b, "1.1")])
    vc = {v["release"]: v for v in lin["version_check"]}
    assert vc["2.5"]["mismatch"] is True and vc["2.5"]["extracted_version"] == "2.4.1.0"
    assert vc["1.1"]["mismatch"] is False


# distinct, stable cfg signatures so adjacent cfg_hash matching threads identity
A = _fn(0x100, "A", 3, 3, 16)
B = _fn(0x200, "B", 5, 6, 48)
C = _fn(0x300, "C", 9, 12, 128)
D = _fn(0x400, "D", 7, 8, 64)
E = _fn(0x500, "E", 11, 15, 200)


@pytest.fixture
def lineage(tmp_path):
    store = FactStore(str(tmp_path / "store"))
    v1, v2, v3 = "1" * 64, "2" * 64, "3" * 64
    store.write(_ents(v1, [A, B, C]))        # C present only here
    store.write(_ents(v2, [A, B, D]))        # C gone, D introduced
    store.write(_ents(v3, [A, B, D, E]))     # E introduced
    lin = build_lineage(store, [(v1, "1.0"), (v2, "1.1"), (v3, "1.2")])
    by_name = {l["name"]: l for l in lin["lineages"]}
    return lin, by_name


def test_releases_and_count(lineage):
    lin, by_name = lineage
    assert lin["releases"] == ["1.0", "1.1", "1.2"]
    assert lin["n_functions"] == 5                       # A,B,C,D,E each one lineage


def test_fossils_span_all_releases(lineage):
    _, by_name = lineage
    assert by_name["A"]["introduced_in"] == "1.0"
    assert by_name["A"]["n_releases"] == 3
    assert by_name["A"]["present_in"] == ["1.0", "1.1", "1.2"]


def test_removed_function_lifespan(lineage):
    # C existed only in 1.0 — introduced and last-seen there (its vulnerable window, if buggy)
    _, by_name = lineage
    assert by_name["C"]["introduced_in"] == "1.0"
    assert by_name["C"]["last_seen_in"] == "1.0"
    assert by_name["C"]["n_releases"] == 1


def test_introduced_mid_history(lineage):
    _, by_name = lineage
    assert by_name["D"]["introduced_in"] == "1.1"        # bisection: D first appears at 1.1
    assert by_name["D"]["present_in"] == ["1.1", "1.2"]
    assert by_name["E"]["introduced_in"] == "1.2"


def test_lineage_id_stable_and_addr_map(lineage):
    _, by_name = lineage
    # the lineage threads the same logical function across versions at its per-release address
    assert by_name["A"]["addr_by_release"] == {"1.0": 0x100, "1.1": 0x100, "1.2": 0x100}
    assert by_name["A"]["lineage_id"].startswith("L")
