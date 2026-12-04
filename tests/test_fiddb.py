"""Function-ID database (DESIGN §P6, fiddb). Build {exact-byte-hash: name} from symboled
references; recover those names on a stripped target with no specific sibling. The byte-reading
path (diff._load_sigs) needs real files, so the logic is exercised here with stubbed signatures;
the end-to-end byte path is validated live against real stripped binaries."""
from __future__ import annotations

from hexql.vr import fiddb
from hexql.vr.matcher import FuncSig


def _sig(addr, name, h):
    return FuncSig(addr=addr, name=name, size=0x40, nblocks=3, edges=3, nargs=1,
                   complexity=1, stackframe=0, maxbuf=0, indirect_calls=0, raw_exact=h)


def test_build_sigdb_keeps_named_only(monkeypatch):
    ref = {0x200: _sig(0x200, "strcpy", "H1"), 0x100: _sig(0x100, "caller", "H2"),
           0x300: _sig(0x300, "FUN_00000300", "H3"),      # default name -> excluded
           0x400: _sig(0x400, "", "")}                    # no hash -> excluded
    monkeypatch.setattr(fiddb, "_load_sigs", lambda store, sha: ref)
    db = fiddb.build_sigdb(None, ["ref"])
    assert db == {"H1": "strcpy", "H2": "caller"}


def test_recover_from_fid_matches_by_exact_hash(monkeypatch):
    tgt = {0x200: _sig(0x200, "FUN_00000200", "H1"),      # same bytes as strcpy -> recovered
           0x100: _sig(0x100, "real_name", "H2"),          # already named -> left alone
           0x900: _sig(0x900, "FUN_00000900", "ZZ")}       # no DB entry -> stays anonymous
    monkeypatch.setattr(fiddb, "_load_sigs", lambda store, sha: tgt)
    rec = fiddb.recover_from_fid(None, "tgt", {"H1": "strcpy", "H2": "caller"})
    assert rec[0x200] == {"name": "strcpy", "method": "fid_exact"}
    assert 0x100 not in rec      # a function that already has a real name is never relabeled
    assert 0x900 not in rec      # an unknown hash recovers nothing (no false sink)


def test_fiddb_accumulates_first_name_wins(monkeypatch):
    # same hash seen in two references; the first ingested name is kept (stable identity)
    refs = {"a": {0x1: _sig(0x1, "memcpy", "H")}, "b": {0x1: _sig(0x1, "memmove", "H")}}
    monkeypatch.setattr(fiddb, "_load_sigs", lambda store, sha: refs[sha])
    assert fiddb.build_sigdb(None, ["a", "b"]) == {"H": "memcpy"}
