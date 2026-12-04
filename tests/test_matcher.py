"""Cross-version function matcher (DESIGN §6.1, P5). Deterministic unit coverage of the
correspondence ladder, change classification, and the report-don't-guess fuzzy gate."""
from __future__ import annotations

from hexql.vr.matcher import FuncSig, byte_hash, match, normalize_elf


def _f(addr, *, raw="", nblocks=1, edges=0, nargs=0, complexity=1, size=16, stackframe=0,
       maxbuf=0, indirect_calls=0, name=""):
    return FuncSig(addr=addr, name=name, size=size, nblocks=nblocks, edges=edges, nargs=nargs,
                   complexity=complexity, stackframe=stackframe, maxbuf=maxbuf,
                   indirect_calls=indirect_calls, raw=raw)


def test_classification_ladder():
    base = {
        1: _f(1, raw="rA", nblocks=3, edges=3, nargs=1, complexity=1, size=16),   # identical
        2: _f(2, raw="rB", nblocks=5, edges=6, nargs=2, complexity=2, size=48),   # modified
        3: _f(3, raw="rC", nblocks=9, edges=12, nargs=0, complexity=4, size=128), # removed
        4: _f(4, raw="rD", nblocks=7, edges=8, nargs=3, complexity=3, size=64),   # modified
    }
    tgt = {
        11: _f(11, raw="rA", nblocks=3, edges=3, nargs=1, complexity=1, size=16),  # == base 1
        12: _f(12, raw="rBx", nblocks=5, edges=6, nargs=2, complexity=2, size=48), # cfg == base 2
        14: _f(14, raw="rDx", nblocks=7, edges=8, nargs=3, complexity=3, size=64), # cfg == base 4
        15: _f(15, raw="rE", nblocks=11, edges=15, nargs=4, complexity=5, size=200),  # added
    }
    r = match(base, tgt)

    assert set(r.matched) == {11, 12, 14}
    assert r.matched[11].method == "byte_exact" and r.matched[11].change_kind == "identical"
    assert r.matched[12].method == "cfg_hash" and r.matched[12].change_kind == "modified"
    assert r.matched[14].method == "cfg_hash"
    assert r.added == [15]
    assert r.removed == [3]

    cov = r.coverage
    assert cov["match_rate"] == 0.75 and cov["overall"] == "partial"
    assert cov["by_method"]["byte_exact"] == 1 and cov["by_method"]["cfg_hash"] == 2
    assert cov["change_kinds"] == {"identical": 1, "modified": 2}


def test_fuzzy_margin_gate_leaves_ambiguous_unmatched():
    # two base candidates with identical features -> a target near both is ambiguous: don't guess
    base = {1: _f(1, nblocks=4, edges=5, size=40), 2: _f(2, nblocks=4, edges=5, size=40)}
    tgt = {11: _f(11, nblocks=4, edges=5, size=40)}
    r = match(base, tgt)
    assert 11 in r.added                 # left unmatched (honest), not guessed into a wrong pair
    assert set(r.removed) == {1, 2}


def test_unmatched_is_the_honest_bucket():
    # nothing in common -> all added/removed, none guessed
    base = {1: _f(1, nblocks=2, edges=1, size=20)}
    tgt = {9: _f(9, nblocks=8, edges=12, size=300)}
    r = match(base, tgt)
    assert r.matched == {}
    assert r.added == [9] and r.removed == [1]


def test_from_rows_builds_call_graph():
    funcs = [{"addr": 1, "name": "a", "size": 10, "nblocks": 1, "edges": 0, "nargs": 0,
              "complexity": 1, "stackframe": 0, "maxbuf": 0, "indirect_calls": 0},
             {"addr": 2, "name": "b", "size": 10, "nblocks": 1, "edges": 0, "nargs": 0,
              "complexity": 1, "stackframe": 0, "maxbuf": 0, "indirect_calls": 0}]
    calls = [{"caller": 1, "callee": 2}, {"caller": 1, "callee": 999}]  # 999 external, dropped
    sigs = FuncSig.from_rows(funcs, calls)
    assert sigs[1].callees == {2}
    assert sigs[2].callers == {1}


def test_byte_hash_normalization_masks_rel32():
    # a call rel32 (E8 + 4-byte disp) is masked so a moved callee doesn't change the hash
    a = b"\x55\xe8\x11\x22\x33\x44\x5d\xc3"
    b = b"\x55\xe8\x99\x88\x77\x66\x5d\xc3"   # same bytes, different call target
    assert byte_hash(a) == byte_hash(b)
    assert byte_hash(a, normalize=False) != byte_hash(b, normalize=False)
