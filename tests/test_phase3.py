"""Phase 3 VR core: sink/source enumeration, method/confidence/bias, coverage."""

from __future__ import annotations

import pytest

from hexql.hashing import sha256_file
from hexql.query import run_query
from hexql.spine.mock import MockSpineAdapter
from hexql.store import FactStore
from hexql.vr.enrich import _coverage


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


# ---- sink enumeration (the xref ⋈ dictionary join) --------------------------

def test_sinks_enumerated(store_sha):
    # memcpy, strcpy (MEM_COPY), system (CMD_EXEC), printf (FORMAT_STRING)
    assert q(store_sha, "sink")["count"] == 4
    assert q(store_sha, "sink.category:MEM_COPY")["count"] == 2
    assert q(store_sha, "sink.category:CMD_EXEC")["count"] == 1


def test_sink_provenance(store_sha):
    assert q(store_sha, "sink.method:import_xref")["count"] == 4
    assert q(store_sha, "sink.confidence:high")["count"] == 4
    assert q(store_sha, "sink.bias:exact")["count"] == 4
    # Phase 3 is structural: value taint is unproven, so tri-state stays undetermined
    assert q(store_sha, "sink.tainted:undetermined")["count"] == 4
    assert q(store_sha, "sink.tainted:tainted")["count"] == 0


def test_sink_reachable_and_function_hop(store_sha):
    assert q(store_sha, "sink.reachable")["count"] == 4
    assert q(store_sha, "sink.function.reachable")["count"] == 4


def test_sink_group_by(store_sha):
    rows = {r["label"]: r["count"] for r in q(store_sha, "sink group_by sink.category")["rows"]}
    assert rows == {"MEM_COPY": 2, "CMD_EXEC": 1, "FORMAT_STRING": 1}


# ---- sources ----------------------------------------------------------------

def test_sources(store_sha):
    # one dictionary source (recv/NETWORK) + one exported-API entry (main/API_ENTRY, §6.3)
    assert q(store_sha, "source")["count"] == 2
    assert q(store_sha, "source.category:NETWORK")["count"] == 1
    assert q(store_sha, "source.category:API_ENTRY")["count"] == 1


# ---- import.dangerous / callsites (the §5 headline) -------------------------

def test_import_dangerous(store_sha):
    assert q(store_sha, "import.dangerous")["count"] == 5          # all but recv
    r = q(store_sha, "import.dangerous order_by import.callsites desc limit 1")
    assert r["returned"] == 1


# ---- function -> sinks/sources traversal ------------------------------------

def test_function_sink_traversal(store_sha):
    assert q(store_sha, "function.sinks.count>0")["count"] == 3     # main, sub_1, sub_2
    assert q(store_sha, "function.sources.count>0")["count"] == 1   # main (recv)


# ---- coverage ---------------------------------------------------------------

def test_coverage_in_result_and_queryable(store_sha):
    r = q(store_sha, "sink")
    # dynamic + symbols + low entropy, but the mock has 1 unresolved indirect call, so the
    # honest grade is `partial`, not `full` (§6.4 — unresolved indirect = missing edge).
    assert r["coverage"]["overall"] == "partial"
    assert r["coverage"]["indirect_total"] > r["coverage"]["indirect_resolved"]
    assert r["coverage"]["linkage"] in ("static", "dynamic")
    assert q(store_sha, "binary.sink_coverage.overall:partial")["count"] == 1


def test_coverage_degrades():
    # static (inlined libc) -> low: sinks invisible without signatures
    assert _coverage({"static": True, "stripped": True, "entropy": 6.0}, [])["overall"] == "low"
    # stripped but dynamic (imports still resolvable) -> partial
    assert _coverage({"static": False, "stripped": True, "entropy": 6.0}, [])["overall"] == "partial"
    # high entropy -> low (packed)
    cov = _coverage({"static": False, "stripped": False, "entropy": 7.9}, [])
    assert cov["overall"] == "low" and cov["packed"]
    # dynamic + symbols + low entropy, no indirect calls -> full
    assert _coverage({"static": False, "stripped": False, "entropy": 6.0}, [])["overall"] == "full"
    # unresolved indirect calls cap full -> partial (missing call-graph edges under-approximate
    # reachability, §6.4); with none present it stays full
    assert _coverage({"static": False, "stripped": False, "entropy": 6.0},
                     [{"indirect_calls": 3}])["overall"] == "partial"
    assert _coverage({"static": False, "stripped": False, "entropy": 6.0},
                     [{"indirect_calls": 0}])["overall"] == "full"
    # symbols honesty from the auto-named fraction, not just the adapter flag: a stripped binary
    # where Ghidra recovered most names (flag says not-stripped) must still read partial, not a
    # false "present" (the civetweb-stripped kink: 0.35 auto-named slipped under any threshold).
    partial = _coverage({"static": False, "stripped": False, "entropy": 6.0},
                        [{"name": f"FUN_{i:x}"} for i in range(35)] + [{"name": f"r{i}"} for i in range(65)])
    assert partial["symbols"] == "partial" and partial["overall"] == "partial"
    assert partial["named_ratio"] == 0.65
    mostly = _coverage({"static": False, "stripped": False, "entropy": 6.0},
                       [{"name": f"FUN_{i:x}"} for i in range(60)] + [{"name": "x"} for _ in range(40)])
    assert mostly["symbols"] == "stripped"
    # PARTIAL name recovery must NOT flip a still-blind binary to full (audit #3): transferring
    # SOME names sets signatures!="none", but 34% still FUN_* -> coverage must stay partial, never
    # read "full". Gate is residual blindness (symbols/named_ratio), not whether any name was recovered.
    rec = [{"name": f"FUN_{i:x}"} for i in range(34)] + \
          [{"name": "rec", "name_recovered": "byte_exact"} for _ in range(66)]
    cov = _coverage({"static": False, "stripped": False, "entropy": 6.0}, rec)
    assert cov["signatures"].startswith("transferred") and cov["overall"] == "partial"
    # a static binary with partial recovery stays low/partial — never full (inlined libc still blind)
    assert _coverage({"static": True, "stripped": False, "entropy": 6.0}, rec)["overall"] != "full"
