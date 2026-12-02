"""Phase 8: taint_vex escalation (gated) + structural barriers (§6.5)."""

from __future__ import annotations

import pytest

from binocular.hashing import sha256_file
from binocular.query import run_query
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


def test_escalation_resolves_taint(ss):
    # pcode_slice leaves non-const args undetermined -> no proven taint
    base = q(ss, "sink.arg[1].tainted:tainted")["count"]
    assert base == 0
    # taint_vex escalation resolves source-reachable non-const args to tainted
    esc = q(ss, "sink.arg[1].tainted:tainted", escalate=True)["count"]
    assert esc > 0


def test_escalation_marks_const_untainted_both(ss):
    # a constant arg is untainted under both providers
    a = q(ss, "sink.arg[1].tainted:untainted")["count"]
    b = q(ss, "sink.arg[1].tainted:untainted", escalate=True)["count"]
    assert b >= a                                   # escalation only adds resolutions


def test_structural_barriers(ss):
    # sub_2 calls snprintf -> its printf sink has a structural barrier
    assert q(ss, "sink.has_barrier")["count"] == 1
    assert q(ss, "not sink.has_barrier")["count"] == 3
    # the §5 headline shape: tainted AND no sanitizer on the path
    tainted = q(ss, "sink.arg[1].tainted:tainted", escalate=True)["count"]
    unbarriered = q(ss, "sink.arg[1].tainted:tainted and not sink.barriers",
                    escalate=True)["count"]
    assert unbarriered <= tainted
